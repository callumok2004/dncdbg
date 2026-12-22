// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#include "debugger/caughtexceptions.h"
#include "config/config.h"
#include "debuginfo/debuginfo.h"
#include "debuginfo/pdb.h"
#include "protocol/dap_events.h"
#include "utils/torelease.h"
#include <map>
#include <mutex>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace DNCDbg::CaughtExceptions
{

namespace
{

// Module address, source file index in the module, line.
using LineKey = std::tuple<CORDB_ADDRESS, uint32_t, int32_t>;

struct State
{
    std::mutex mutex;
    std::unordered_map<DWORD, std::string> reachedUserCode; // Thread ID to the exception type.
    std::map<LineKey, CaughtExceptionsLine> lines;
    std::vector<LineKey> unreported;
    std::chrono::steady_clock::time_point lastReport;
};

State &GetState()
{
    static State state;
    return state;
}

bool IsUserCode(ICorDebugFrame *pFrame)
{
    if (!Config::GetJustMyCode())
    {
        return true;
    }

    BOOL jmcStatus = FALSE;
    ToRelease<ICorDebugFunction> trFunction;
    ToRelease<ICorDebugFunction2> trFunction2;
    return SUCCEEDED(pFrame->GetFunction(&trFunction)) &&
           SUCCEEDED(trFunction->QueryInterface(IID_ICorDebugFunction2, reinterpret_cast<void **>(&trFunction2))) &&
           SUCCEEDED(trFunction2->GetJMCStatus(&jmcStatus)) &&
           jmcStatus == TRUE;
}

// Finds the innermost user code line of the thread's stack.
bool FindLine(ICorDebugThread *pThread, LineKey &line)
{
    // User code calls into the framework are rarely deep, don't walk endless stacks for every exception.
    constexpr int maxFrames = 64;

    ToRelease<ICorDebugFrame> trFrame;
    if (FAILED(pThread->GetActiveFrame(&trFrame)))
    {
        return false;
    }

    for (int i = 0; i < maxFrames && trFrame != nullptr; ++i)
    {
        PDB::SequencePoint sequencePoint;
        PDB::GlobalFileIndex fileIndex;
        if (IsUserCode(trFrame) &&
            SUCCEEDED(DebugInfo::GetSequencePointByFrame(trFrame, sequencePoint, &fileIndex)))
        {
            line = {fileIndex.modAddress, fileIndex.sourceFileIndex, sequencePoint.startLine};
            return true;
        }

        ToRelease<ICorDebugFrame> trCaller;
        if (FAILED(trFrame->GetCaller(&trCaller)))
        {
            return false;
        }
        trFrame = trCaller.Detach();
    }

    return false;
}

void ReportLocked(State &state)
{
    state.lastReport = std::chrono::steady_clock::now();
    if (state.unreported.empty())
    {
        return;
    }

    std::vector<CaughtExceptionsLine> lines;
    lines.reserve(state.unreported.size());
    for (const LineKey &key : state.unreported)
    {
        CaughtExceptionsLine &line = state.lines.at(key);
        line.reported = true;
        lines.emplace_back(line);
    }
    state.unreported.clear();

    DAP::EmitCaughtExceptionsEvent(lines);
}

void Count(State &state, const LineKey &key, const std::string &excType)
{
    const auto [it, inserted] = state.lines.try_emplace(key);
    CaughtExceptionsLine &line = it->second;
    if (inserted)
    {
        std::string path;
        std::string algorithm;
        std::string checksum;
        if (SUCCEEDED(DebugInfo::GetSourceFile({std::get<0>(key), std::get<1>(key)}, path, algorithm,
                                               checksum)))
        {
            line.source = Source(path, 0);
        }
        line.line = std::get<2>(key);
        line.excType = excType;
    }
    else if (line.excType != excType)
    {
        line.excType.clear(); // Different types come from this line.
    }

    ++line.count;

    if (line.reported && !line.source.IsNull())
    {
        line.reported = false;
        state.unreported.emplace_back(key);
    }

    if (std::chrono::steady_clock::now() - state.lastReport >= ReportInterval)
    {
        ReportLocked(state);
    }
}

} // unnamed namespace

void Track(ICorDebugThread *pThread, DWORD tid, ExceptionCallbackType eventType, const std::string &excType,
           bool rethrow)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);

    switch (eventType)
    {
        case ExceptionCallbackType::UserFirstChance:
            state.reachedUserCode.insert_or_assign(tid, excType);
            break;

        case ExceptionCallbackType::CatchHandlerFound:
        case ExceptionCallbackType::UserCatchHandlerFound:
        {
            const auto it = state.reachedUserCode.find(tid);
            if (it == state.reachedUserCode.end())
            {
                break;
            }

            // Note, the stack is still intact here, while at the first chance the active frame is a runtime helper.
            LineKey line;
            if (!rethrow && FindLine(pThread, line))
            {
                Count(state, line, it->second);
            }
            state.reachedUserCode.erase(it);
            break;
        }

        default:
            state.reachedUserCode.erase(tid);
            break;
    }
}

void ExitThread(DWORD tid)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    state.reachedUserCode.erase(tid);
}

void Report()
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    ReportLocked(state);
}

bool HasUnreported()
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    return !state.unreported.empty();
}

void Cleanup()
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    state.reachedUserCode.clear();
    state.lines.clear();
    state.unreported.clear();
    state.lastReport = {};
}

} // namespace DNCDbg::CaughtExceptions
