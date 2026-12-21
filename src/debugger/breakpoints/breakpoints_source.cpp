// Copyright (c) 2021-2025 Samsung Electronics Co., Ltd.
// Copyright (c) 2026 Mikhail Kurinnoi
// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#include "debugger/breakpoints/breakpoints_source.h"
#include "debugger/breakpoints/internal_helpers.h"
#include "debugger/evaluation/evalhelpers/metadata.h"
#include "debugger/evaluation/evalhelpers/textwitheval.h"
#include "debugger/frames.h"
#include "debugger/threads.h"
#include "debuginfo/debuginfo.h"
#include "debuginfo/pdb.h"
#include "debuginfo/sourcereference.h"
#include "metadata/helpers.h"
#include "metadata/modules.h"
#include "protocol/dap_events.h"
#include "utils/hresult.h"
#include "utils/int_to_string.h"
#include "utils/logger.h"
#include "utils/torelease.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <list>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace DNCDbg::SourceBreakpoints
{

namespace
{

using LineColumn = std::pair<int32_t, int32_t>;

// Hash functor for the (line, column) key used in unordered containers.
struct LineColumnHash
{
    std::size_t operator()(const LineColumn &key) const noexcept
    {
        std::size_t hash = BreakpointHelpers::HashCombine(0, std::hash<int32_t>{}(key.first));
        hash = BreakpointHelpers::HashCombine(hash, std::hash<int32_t>{}(key.second));
        return hash;
    }
};

std::mutex &GetBreakpointsMutex()
{
    static std::mutex breakpointsMutex;
    return breakpointsMutex;
}

// Resolved location of a source breakpoint. The location identity (module address, method token and IL offset)
// is stored next to the breakpoint object, so the breakpoint callback matches the hit breakpoint with integer
// comparisons instead of several debugger API calls for each resolved location.
struct ResolvedSourceBreakpoint
{
    ToRelease<ICorDebugFunctionBreakpoint> trFuncBreakpoint;
    CORDB_ADDRESS nativeAddress{0};
    CORDB_ADDRESS modAddress{0};
    mdMethodDef methodToken{mdMethodDefNil};
    uint32_t ilOffset{0};

    ResolvedSourceBreakpoint(ICorDebugFunctionBreakpoint *pFuncBreakpoint, CORDB_ADDRESS nativeAddress_,
                             CORDB_ADDRESS modAddress_, mdMethodDef methodToken_, uint32_t ilOffset_) noexcept
        : trFuncBreakpoint(pFuncBreakpoint),
          nativeAddress(nativeAddress_),
          modAddress(modAddress_),
          methodToken(methodToken_),
          ilOffset(ilOffset_)
    {
    }

    [[nodiscard]] bool IsSameLocation(CORDB_ADDRESS modAddress_, mdMethodDef methodToken_,
                                      uint32_t ilOffset_) const noexcept
    {
        return modAddress == modAddress_ && methodToken == methodToken_ && ilOffset == ilOffset_;
    }

    ResolvedSourceBreakpoint(ResolvedSourceBreakpoint &&) = default;
    ResolvedSourceBreakpoint(const ResolvedSourceBreakpoint &) = delete;
    ResolvedSourceBreakpoint &operator=(ResolvedSourceBreakpoint &&) = default;
    ResolvedSourceBreakpoint &operator=(const ResolvedSourceBreakpoint &) = delete;
    ~ResolvedSourceBreakpoint() = default;
};

struct ManagedSourceBreakpoint
{
    uint32_t id{0};
    int32_t lineNum{0};
    int32_t columnNum{0};
    int32_t endLine{0};
    int32_t endColumn{0};
    // Shared by all modules the breakpoint is bound in, hit conditions count hits of the breakpoint, not of a module.
    std::shared_ptr<uint32_t> hitCount;
    HitCondition hitCondition;
    std::string condition;
    std::string logMessage;
    // Parsed logMessage string, each entry is a pair: <text, isExpression>.
    std::vector<std::pair<std::string, bool>> logMessageParts;
    // Bit mask of the special tokens that occur in the expression parts of the parsed logMessage
    // (see GetSpecialTokensMask() and SpecialToken).
    uint32_t specialTokensMask{0};
    // In case of a code line in a constructor, we could resolve multiple methods for the breakpoint.
    // For example, `MyType obj = new MyType(1);` will be added to all class constructors.
    std::vector<ResolvedSourceBreakpoint> resolvedBreakpoints;

    [[nodiscard]] bool IsVerified() const
    {
        return !resolvedBreakpoints.empty();
    }

    ManagedSourceBreakpoint() = default;
    ~ManagedSourceBreakpoint();

    void ToBreakpoint(Breakpoint &breakpoint, const std::string &sourceFile, int32_t sourceReference,
                      const std::string *pAlgorithm = nullptr, const std::string *pChecksum = nullptr) const;

    ManagedSourceBreakpoint(ManagedSourceBreakpoint &&) = default;
    ManagedSourceBreakpoint(const ManagedSourceBreakpoint &) = delete;
    ManagedSourceBreakpoint &operator=(ManagedSourceBreakpoint &&) = default;
    ManagedSourceBreakpoint &operator=(const ManagedSourceBreakpoint &) = delete;
};

ManagedSourceBreakpoint::~ManagedSourceBreakpoint()
{
    for (ResolvedSourceBreakpoint &resolvedBreakpoint : resolvedBreakpoints)
    {
        BreakpointHelpers::DeactivateManagedBreakpoint(resolvedBreakpoint.trFuncBreakpoint);
    }
}

void ManagedSourceBreakpoint::ToBreakpoint(Breakpoint &breakpoint, const std::string &sourceFile,
                                           int32_t sourceReference, const std::string *pAlgorithm,
                                           const std::string *pChecksum) const
{
    breakpoint.id = this->id;
    breakpoint.verified = this->IsVerified();
    breakpoint.source = Source(sourceFile, sourceReference);
    if (pAlgorithm != nullptr && pChecksum != nullptr && !(*pAlgorithm).empty() && !(*pChecksum).empty())
    {
        breakpoint.source.checksums.emplace_back(*pAlgorithm, *pChecksum);
    }
    breakpoint.line = this->lineNum;
    breakpoint.column = this->columnNum;
    breakpoint.endLine = this->endLine;
    breakpoint.endColumn = this->endColumn;
}

struct ManagedSourceBreakpointMapping
{
    SourceBreakpoint breakpoint{0, 0};
    uint32_t id{0};
    int32_t sourceReference{0};
    std::vector<Checksum> checksums;
    // Same source file could be compiled into several modules, the breakpoint is bound in every module that has code at
    // the line. Each binding is a ManagedSourceBreakpoint in GetSourceResolvedBreakpoints() with this mapping id.
    struct Binding
    {
        PDB::GlobalFileIndex globalFileIndex;
        int32_t lineNum{0};
        int32_t columnNum{0};
    };
    std::vector<Binding> bindings;
    std::shared_ptr<uint32_t> hitCount{std::make_shared<uint32_t>(0)};

    [[nodiscard]] bool IsResolved() const
    {
        return !bindings.empty();
    }

    void Reset()
    {
        bindings.clear();
        *hitCount = 0;
    }

    ManagedSourceBreakpointMapping() = default;
    ManagedSourceBreakpointMapping(ManagedSourceBreakpointMapping &&) = default;
    ManagedSourceBreakpointMapping(const ManagedSourceBreakpointMapping &) = delete;
    ManagedSourceBreakpointMapping &operator=(ManagedSourceBreakpointMapping &&) = delete;
    ManagedSourceBreakpointMapping &operator=(const ManagedSourceBreakpointMapping &) = delete;

    ~ManagedSourceBreakpointMapping() = default;
};

// Resolved source breakpoints:
// Mapped for fast search, the mapping data is in the container below:
// resolved global source path index -> resolved (line, column) pair -> all ManagedSourceBreakpoint objects resolved to
// this line:column.
using ResolvedBreakpointsInFile = std::unordered_map<LineColumn, std::list<ManagedSourceBreakpoint>, LineColumnHash>;
using ResolvedBreakpoints =
    std::unordered_map<PDB::GlobalFileIndex, ResolvedBreakpointsInFile, PDB::GlobalFileIndexHash>;

ResolvedBreakpoints &GetSourceResolvedBreakpoints()
{
    static ResolvedBreakpoints sourceResolvedBreakpoints;
    return sourceResolvedBreakpoints;
}

// Mapping for the input SourceBreakpoint array (input from protocol) to ManagedSourceBreakpoint or unresolved
// breakpoint. Note, unlike FunctionBreakpoints, for a resolved breakpoint the source path and/or line number could have
// changed. In this way we can connect new input data with previous data and properly add/remove resolved and unresolved
// breakpoints. The container has a structure for fast comparison of the current breakpoint data with the new breakpoint
// data from the protocol: path to source -> list of ManagedSourceBreakpointMapping that includes SourceBreakpoint (from
// protocol) and resolution-related data.
using SourceBreakpointMappingById = std::unordered_map<std::string, std::list<ManagedSourceBreakpointMapping>>;

SourceBreakpointMappingById &GetSourceBreakpointMapping()
{
    static SourceBreakpointMappingById sourceBreakpointMapping;
    return sourceBreakpointMapping;
}

HRESULT ActivateSourceBreakpoint(ManagedSourceBreakpoint &bp, const std::string &sourcePath,
                                 const std::vector<PDB::ResolvedBreakpoint> &resolvedPoints)
{
    HRESULT hr = S_OK;
    CORDB_ADDRESS modAddress = 0;
    CORDB_ADDRESS modAddressTrack = 0;
    bp.resolvedBreakpoints.reserve(resolvedPoints.size());
    for (const auto &resolvedBP : resolvedPoints)
    {
        // Note, we might have a situation with the same source path in different modules.
        // DAP and the internal debugger routine don't support this case.
        IfFailRet(resolvedBP.trModule->GetBaseAddress(&modAddressTrack));
        if ((modAddress != 0U) && (modAddress != modAddressTrack))
        {
            LOGW(log << "During breakpoint resolve, multiple modules with same source file path were detected.");
            LOGW(log << "File name: " << sourcePath);
            LOGW(log << "Breakpoint activated in module: "
                     << Modules::GetModuleFilePath(resolvedPoints.at(0).trModule));
            LOGW(log << "Ignored module: " << Modules::GetModuleFilePath(resolvedBP.trModule));
            continue;
        }

        IfFailRet(BreakpointHelpers::SkipBreakpoint(resolvedBP.trModule, resolvedBP.methodToken));
        if (hr == S_SKIP)
        {
            continue;
        }

        modAddress = modAddressTrack;
        ToRelease<ICorDebugFunctionBreakpoint> trFuncBreakpoint;
        IfFailRet(BreakpointHelpers::ActivateManagedBreakpoint(modAddress, resolvedBP.methodToken, resolvedBP.ilOffset,
                                                               resolvedBP.trModule, &trFuncBreakpoint));
        CORDB_ADDRESS nativeAddress = 0;
        BreakpointHelpers::GetBreakpointNativeAddress(trFuncBreakpoint, nativeAddress);
        bp.resolvedBreakpoints.emplace_back(trFuncBreakpoint.Detach(), nativeAddress, modAddress,
                                            resolvedBP.methodToken, resolvedBP.ilOffset);
    }

    if (modAddress == 0)
    {
        return E_FAIL;
    }

    // No reason to leave extra space here, since a breakpoint could be set up for 1 module only (no more breakpoints
    // will be added).
    bp.resolvedBreakpoints.shrink_to_fit();

    // The same for multiple breakpoint resolution for one module.
    bp.lineNum = resolvedPoints.at(0).startLine;
    bp.columnNum = resolvedPoints.at(0).startColumn;
    bp.endLine = resolvedPoints.at(0).endLine;
    bp.endColumn = resolvedPoints.at(0).endColumn;

    return S_OK;
}

ManagedSourceBreakpoint *FindBound(uint32_t id, const ManagedSourceBreakpointMapping::Binding &binding)
{
    const auto bMap_it = GetSourceResolvedBreakpoints().find(binding.globalFileIndex);
    if (bMap_it == GetSourceResolvedBreakpoints().end())
    {
        return nullptr;
    }

    const auto bList_it = bMap_it->second.find({binding.lineNum, binding.columnNum});
    if (bList_it == bMap_it->second.end())
    {
        return nullptr;
    }

    for (auto &bp : bList_it->second)
    {
        if (bp.id == id)
        {
            return &bp;
        }
    }

    return nullptr;
}

void RemoveBound(uint32_t id, const ManagedSourceBreakpointMapping::Binding &binding)
{
    const auto bMap_it = GetSourceResolvedBreakpoints().find(binding.globalFileIndex);
    if (bMap_it == GetSourceResolvedBreakpoints().end())
    {
        return;
    }

    const auto bList_it = bMap_it->second.find({binding.lineNum, binding.columnNum});
    if (bList_it == bMap_it->second.end())
    {
        return;
    }

    bList_it->second.remove_if([id](const ManagedSourceBreakpoint &bp)
    {
        return bp.id == id;
    });

    if (bList_it->second.empty())
    {
        bMap_it->second.erase(bList_it);
    }

    if (bMap_it->second.empty())
    {
        GetSourceResolvedBreakpoints().erase(bMap_it);
    }
}

void UnbindAll(ManagedSourceBreakpointMapping &initialBreakpoint)
{
    for (const auto &binding : initialBreakpoint.bindings)
    {
        RemoveBound(initialBreakpoint.id, binding);
    }

    initialBreakpoint.Reset();
}

template <typename Callback>
void ForEachBound(const ManagedSourceBreakpointMapping &initialBreakpoint, Callback &&cb)
{
    for (const auto &binding : initialBreakpoint.bindings)
    {
        if (ManagedSourceBreakpoint *pBound = FindBound(initialBreakpoint.id, binding))
        {
            cb(*pBound);
        }
    }
}

ManagedSourceBreakpoint CreateManagedBreakpoint(const ManagedSourceBreakpointMapping &initialBreakpoint)
{
    ManagedSourceBreakpoint bp;
    bp.id = initialBreakpoint.id;
    bp.lineNum = initialBreakpoint.breakpoint.line;
    bp.columnNum = initialBreakpoint.breakpoint.column;
    bp.endLine = initialBreakpoint.breakpoint.line;
    bp.endColumn = initialBreakpoint.breakpoint.column;
    bp.condition = initialBreakpoint.breakpoint.condition;
    bp.hitCondition = initialBreakpoint.breakpoint.hitCondition;
    bp.logMessage = initialBreakpoint.breakpoint.logMessage;
    bp.hitCount = initialBreakpoint.hitCount;
    return bp;
}

// Binds the breakpoint in one module, the same way the MSVS debugger does: the breakpoint is bound in every module
// that has code at the requested line (inside a method it is still adjusted to the closest sequence point),
// modules without code at the line get no binding. Moving the location outside of methods is up to the IDE.
// Returns S_OK if a new binding was added, S_FALSE otherwise.
HRESULT BindInModule(ManagedSourceBreakpointMapping &initialBreakpoint, const std::string &pathToSource,
                     CORDB_ADDRESS modAddress)
{
    ManagedSourceBreakpoint bp = CreateManagedBreakpoint(initialBreakpoint);
    Source source(pathToSource, initialBreakpoint.sourceReference);
    source.checksums = initialBreakpoint.checksums;

    PDB::GlobalFileIndex globalFileIndex;
    std::vector<PDB::ResolvedBreakpoint> resolvedPoints;
    bool exact = false;
    if (pathToSource.empty() ||
        bp.lineNum <= 0 ||
        FAILED(DebugInfo::ResolveBreakpoint(modAddress, source, bp.lineNum, bp.columnNum, &globalFileIndex,
                                            resolvedPoints, &exact)) ||
        resolvedPoints.empty())
    {
        return S_FALSE;
    }

    for (const auto &binding : initialBreakpoint.bindings)
    {
        if (binding.globalFileIndex.modAddress == globalFileIndex.modAddress)
        {
            return S_FALSE;
        }
    }

    if (!exact || FAILED(ActivateSourceBreakpoint(bp, pathToSource, resolvedPoints)))
    {
        return S_FALSE;
    }

    initialBreakpoint.bindings.push_back({globalFileIndex, bp.lineNum, bp.columnNum});
    GetSourceResolvedBreakpoints()[globalFileIndex][{bp.lineNum, bp.columnNum}].push_back(std::move(bp));
    return S_OK;
}

HRESULT BindInAllModules(ManagedSourceBreakpointMapping &initialBreakpoint, const std::string &pathToSource)
{
    std::vector<CORDB_ADDRESS> modAddresses;
    DebugInfo::GetEachPDBInfo([&](const PDBInfo &pdbInfo) -> HRESULT
    {
        CORDB_ADDRESS modAddress = 0;
        if (pdbInfo.m_trModule != nullptr && SUCCEEDED(pdbInfo.m_trModule->GetBaseAddress(&modAddress)))
        {
            modAddresses.push_back(modAddress);
        }
        return S_OK;
    });

    HRESULT result = S_FALSE;
    for (const CORDB_ADDRESS modAddress : modAddresses)
    {
        if (BindInModule(initialBreakpoint, pathToSource, modAddress) == S_OK)
        {
            result = S_OK;
        }
    }

    return result;
}

void ToBreakpoint(const ManagedSourceBreakpointMapping &initialBreakpoint, const std::string &pathToSource,
                  Breakpoint &breakpoint)
{
    if (initialBreakpoint.IsResolved())
    {
        const auto &binding = initialBreakpoint.bindings.at(0);
        if (const ManagedSourceBreakpoint *pBound = FindBound(initialBreakpoint.id, binding))
        {
            std::string resolvedPath;
            std::string algorithm;
            std::string checksum;
            DebugInfo::GetSourceFile(binding.globalFileIndex, resolvedPath, algorithm, checksum);
            int32_t sourceReference = 0;
            SourceReference::GetSourceReference(binding.globalFileIndex, sourceReference, resolvedPath);
            pBound->ToBreakpoint(breakpoint, resolvedPath, sourceReference, &algorithm, &checksum);
            return;
        }
    }

    const ManagedSourceBreakpoint bp = CreateManagedBreakpoint(initialBreakpoint);
    bp.ToBreakpoint(breakpoint, pathToSource, initialBreakpoint.sourceReference);
}

// Special tokens supported in the expression parts of a logpoint message (see ExpandLogMessageTokens()).
constexpr std::string_view filePosToken = "$FILEPOS";
constexpr std::string_view functionToken = "$FUNCTION";
constexpr std::string_view addressToken = "$ADDRESS";
constexpr std::string_view tidToken = "$TID";
constexpr std::string_view pidToken = "$PID";
constexpr std::string_view threadNameToken = "$TNAME";
constexpr std::string_view callerToken = "$CALLER";
constexpr std::string_view callstackToken = "$CALLSTACK";
constexpr std::string_view tickToken = "$TICK";
constexpr std::string_view hitCountToken = "$HITCOUNT";

// The special tokens are identified by an index, so the set of tokens used by a logpoint message
// is stored as a bit mask (see ManagedSourceBreakpoint::specialTokensMask).
enum class SpecialToken : uint8_t
{
    FilePos,
    Function,
    Address,
    Tid,
    Pid,
    ThreadName,
    Caller,
    Callstack,
    Tick,
    HitCount,
    size
};

constexpr uint32_t ToTokenMask(SpecialToken token) noexcept
{
    return 1U << static_cast<uint32_t>(token);
}

// All special tokens are listed here, in the SpecialToken order, so that the expression parts of
// a logpoint message can be checked for them.
constexpr std::array specialTokens{filePosToken,    functionToken, addressToken,   tidToken,  pidToken,
                                   threadNameToken, callerToken,   callstackToken, tickToken, hitCountToken};

static_assert(specialTokens.size() == static_cast<std::size_t>(SpecialToken::size),
              "The special token table must cover all SpecialToken values.");

// Returns the bit mask of the special tokens that occur in the expression parts (the text between
// curly braces) of the parsed logpoint message. All tokens are searched in a single pass, and the
// mask is stored in the breakpoint, so the message is scanned only once, when it is parsed.
uint32_t GetSpecialTokensMask(const std::vector<std::pair<std::string, bool>> &logMessageParts)
{
    constexpr uint32_t allTokensMask = ToTokenMask(SpecialToken::size) - 1U;

    uint32_t mask = 0;
    for (const auto &[text, isExpression] : logMessageParts)
    {
        if (!isExpression)
        {
            continue;
        }

        // Every special token starts with '$', so the text is scanned only at the '$' positions
        // instead of once per token.
        const std::string_view view = text;
        for (std::size_t pos = view.find('$'); pos != std::string_view::npos && mask != allTokensMask;
             pos = view.find('$', pos + 1))
        {
            for (std::size_t index = 0; index < specialTokens.size(); ++index)
            {
                const uint32_t tokenMask = 1U << static_cast<uint32_t>(index);
                if ((mask & tokenMask) != 0U)
                {
                    continue; // the token was already found
                }

                if (view.substr(pos, specialTokens.at(index).size()) == specialTokens.at(index))
                {
                    mask |= tokenMask;
                }
            }
        }

        if (mask == allTokensMask)
        {
            break; // all tokens are found, there is no need to scan the remaining parts
        }
    }

    return mask;
}

// Message reported when the condition of a breakpoint fails to evaluate.
constexpr std::string_view conditionEvaluationErrorMessage =
    "Breakpoint error: The condition for a breakpoint failed to evaluate and will be removed. The condition was '";

// Maximum length of a decimal line or column number (the optional sign and the digits of int32_t),
// see AppendInteger().
constexpr std::size_t sourceLocationNumberMaxChars =
    static_cast<std::size_t>(std::numeric_limits<int32_t>::digits10) + 2;

// The ':' separator and the line number appended to the source file path in the $FILEPOS token.
constexpr std::size_t filePosSuffixMaxChars = 1 + sourceLocationNumberMaxChars;

// Two ':' separators, the line and column numbers, and the trailing newline that are appended to the
// condition evaluation error message.
constexpr std::size_t conditionErrorLocationMaxChars = 2 + (2 * sourceLocationNumberMaxChars) + 1;

// Fixed parts of the condition evaluation error message, placed between the condition, the returned error
// and the source location.
constexpr std::string_view conditionErrorDetailsPrefix = "'. The error returned was '";
constexpr std::string_view conditionErrorLocationPrefix = "'. - ";

// Wraps the text in a C# verbatim string literal (@"..."), so the evaluated value matches the text as is.
// Embedded double quotes are doubled, as the literal syntax requires.
std::string ToVerbatimStringLiteral(const std::string &text)
{
    const auto quotesCount = static_cast<std::size_t>(std::count(text.cbegin(), text.cend(), '"'));

    std::string result;
    result.reserve(text.size() + quotesCount + 3);
    result += "@\"";
    for (const char c : text)
    {
        if (c == '"')
        {
            result += "\"\"";
            continue;
        }

        result.push_back(c);
    }

    result += '"';
    return result;
}

// Returns the text with every special token occurrence replaced by its value.
// Tokens are expanded from left to right, so the substituted values themselves are never
// expanded again.
std::string ExpandSpecialTokens(const std::string &text,
                                const std::vector<std::pair<std::string_view, std::string>> &tokenValues)
{
    std::string result;
    // The expanded text is usually longer than the source text, because the tokens are replaced by values,
    // but the source size is still a good starting point that avoids the initial reallocations.
    result.reserve(text.size());

    // Every special token starts with '$', so the text is scanned only at the '$' positions.
    // Copying is done by ranges: [copyFrom, pos) is copied as is, the matched token is replaced by its value.
    const std::string_view view = text;
    std::size_t copyFrom = 0;
    std::size_t pos = view.find('$');
    while (pos != std::string_view::npos)
    {
        const std::pair<std::string_view, std::string> *pMatch = nullptr;
        for (const auto &tokenValue : tokenValues)
        {
            if (view.substr(pos, tokenValue.first.size()) == tokenValue.first)
            {
                pMatch = &tokenValue;
                break;
            }
        }

        if (pMatch == nullptr)
        {
            pos = view.find('$', pos + 1);
            continue;
        }

        result.append(view.data() + copyFrom, pos - copyFrom);
        result.append(pMatch->second);
        copyFrom = pos + pMatch->first.size();
        pos = view.find('$', copyFrom);
    }

    result.append(view.data() + copyFrom, view.size() - copyFrom);
    return result;
}

// Returns the fully qualified display name of the method executed by the frame (the user code, if the frame
// belongs to an async or compiler-generated state machine). Returns a placeholder if the name cannot be resolved.
std::string GetDisplayMethodName(ICorDebugFrame *pFrame)
{
    std::string displayMethodName;
    if (FAILED(EvalMetadataHelpers::GetFQDisplayRealCodeMethodName(pFrame, displayMethodName)))
    {
        displayMethodName = "[Unnamed managed method in optimized code]";
    }

    return displayMethodName;
}

// Returns the fully qualified display name of the method that called the frame (the user code, if the
// caller frame belongs to an async or compiler-generated state machine). Returns a placeholder if the
// caller cannot be resolved.
std::string GetCallerDisplayMethodName(ICorDebugFrame *pFrame)
{
    ToRelease<ICorDebugFrame> trCallerFrame;
    if (FAILED(pFrame->GetCaller(&trCallerFrame)) || trCallerFrame == nullptr)
    {
        return "[Unknown Frame]";
    }

    return GetDisplayMethodName(trCallerFrame);
}

// Returns the call stack of the thread as newline-separated frame names, starting from the current
// frame. Returns a placeholder if the stack cannot be retrieved.
std::string GetCallStack(ICorDebugThread *pThread)
{
    std::vector<StackFrame> stackFrames;
    const ThreadId threadId(Threads::GetId(pThread));

    if (FAILED(GetStackFrames(pThread, threadId, FrameLevel(0), 0, stackFrames)) || stackFrames.empty())
    {
        return "[Unknown Stack]";
    }

    std::size_t stackSize = stackFrames.size() - 1; // newline separators
    for (const auto &frame : stackFrames)
    {
        stackSize += frame.name.size();
    }

    std::string strStack;
    strStack.reserve(stackSize);
    for (const auto &frame : stackFrames)
    {
        if (!strStack.empty())
        {
            strStack += '\n';
        }

        strStack += frame.name;
    }

    return strStack;
}

// Returns the number of milliseconds elapsed since the steady clock epoch.
std::string GetTickCountMs()
{
    const auto now = std::chrono::steady_clock::now();
    const auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch());
    return IntegerToString(duration.count());
}

// Expands the special tokens of the current breakpoint hit in the expression parts of the parsed
// logpoint message. Text parts are copied as is. The result is stored in expandedLogMessageParts.
void ExpandLogMessageTokens(const ManagedSourceBreakpoint &b, ICorDebugThread *pThread, ICorDebugFrame *pFrame,
                            const std::string &sourceFilePath, CORDB_ADDRESS nativeAddress,
                            std::vector<std::pair<std::string, bool>> &expandedLogMessageParts)
{
    const uint32_t tokensMask = b.specialTokensMask;

    // Only the tokens that actually occur in the message are resolved, since the values of the $FUNCTION,
    // $TNAME, $CALLER and $CALLSTACK tokens are relatively expensive to obtain.
    // $TID and $PID are replaced with pseudo-variables, which the evaluator resolves to the actual IDs.
    // The vector is sized for the tokens used by the message, so no memory is wasted.
    std::size_t tokenCount = 0;
    for (uint32_t mask = tokensMask; mask != 0U; mask &= mask - 1U)
    {
        ++tokenCount;
    }

    std::vector<std::pair<std::string_view, std::string>> tokenValues;
    tokenValues.reserve(tokenCount);

    if ((tokensMask & ToTokenMask(SpecialToken::FilePos)) != 0U)
    {
        std::string filePos;
        filePos.reserve(sourceFilePath.size() + filePosSuffixMaxChars);
        filePos += sourceFilePath;
        filePos += ':';
        AppendInteger(filePos, b.lineNum);
        tokenValues.emplace_back(filePosToken, ToVerbatimStringLiteral(filePos));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Address)) != 0U)
    {
        tokenValues.emplace_back(addressToken, ToVerbatimStringLiteral(MetadataHelpers::AddrToString(nativeAddress)));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Tid)) != 0U)
    {
        tokenValues.emplace_back(tidToken, "$tid");
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Pid)) != 0U)
    {
        tokenValues.emplace_back(pidToken, "$pid");
    }
    if ((tokensMask & ToTokenMask(SpecialToken::HitCount)) != 0U)
    {
        tokenValues.emplace_back(hitCountToken, IntegerToString(*b.hitCount));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Function)) != 0U)
    {
        tokenValues.emplace_back(functionToken, ToVerbatimStringLiteral(GetDisplayMethodName(pFrame)));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::ThreadName)) != 0U)
    {
        tokenValues.emplace_back(threadNameToken, ToVerbatimStringLiteral(Threads::GetThreadName(pThread)));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Caller)) != 0U)
    {
        tokenValues.emplace_back(callerToken, ToVerbatimStringLiteral(GetCallerDisplayMethodName(pFrame)));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Callstack)) != 0U)
    {
        tokenValues.emplace_back(callstackToken, ToVerbatimStringLiteral(GetCallStack(pThread)));
    }
    if ((tokensMask & ToTokenMask(SpecialToken::Tick)) != 0U)
    {
        tokenValues.emplace_back(tickToken, GetTickCountMs());
    }

    expandedLogMessageParts.reserve(b.logMessageParts.size());
    for (const auto &[text, isExpression] : b.logMessageParts)
    {
        if (isExpression)
        {
            expandedLogMessageParts.emplace_back(ExpandSpecialTokens(text, tokenValues), true);
            continue;
        }

        expandedLogMessageParts.emplace_back(text, false);
    }
}

} // unnamed namespace

HRESULT CheckBreakpointHit(ICorDebugThread *pThread, ICorDebugBreakpoint *pBreakpoint,
                           std::vector<uint32_t> &hitBreakpointIds)
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    ResolvedBreakpoints &sourceResolvedBreakpoints = GetSourceResolvedBreakpoints();
    if (sourceResolvedBreakpoints.empty())
    {
        return S_FALSE; // Stopped at a break, but no breakpoints.
    }

    HRESULT hr = S_OK;
    ToRelease<ICorDebugFunctionBreakpoint> trFunctionBreakpoint;
    IfFailRet(
        pBreakpoint->QueryInterface(IID_ICorDebugFunctionBreakpoint, reinterpret_cast<void **>(&trFunctionBreakpoint)));

    uint32_t hitIlOffset = 0;
    IfFailRet(trFunctionBreakpoint->GetOffset(&hitIlOffset));

    ToRelease<ICorDebugFunction> trHitFunction;
    IfFailRet(trFunctionBreakpoint->GetFunction(&trHitFunction));

    mdMethodDef hitMethodToken = mdMethodDefNil;
    IfFailRet(trHitFunction->GetToken(&hitMethodToken));

    ToRelease<ICorDebugModule> trHitModule;
    IfFailRet(trHitFunction->GetModule(&trHitModule));

    CORDB_ADDRESS hitModAddress = 0;
    IfFailRet(trHitModule->GetBaseAddress(&hitModAddress));

    ToRelease<ICorDebugFrame> trFrame;
    IfFailRet(pThread->GetActiveFrame(&trFrame));
    if (trFrame == nullptr)
    {
        return E_FAIL;
    }

    PDB::SequencePoint sp;
    PDB::GlobalFileIndex globalFileIndex;
    IfFailRet(DebugInfo::GetSequencePointByFrame(trFrame, sp, &globalFileIndex));

    const auto fileIt = sourceResolvedBreakpoints.find(globalFileIndex);
    if (fileIt == sourceResolvedBreakpoints.cend())
    {
        return E_FAIL;
    }

    ResolvedBreakpointsInFile &breakpointsInSource = fileIt->second;
    const auto lineIt = breakpointsInSource.find(LineColumn(sp.startLine, sp.startColumn));
    if (lineIt == breakpointsInSource.cend())
    {
        return S_FALSE; // Stopped at a break, but no breakpoints.
    }

    std::list<ManagedSourceBreakpoint> &bList = lineIt->second;
    if (bList.empty())
    {
        return S_FALSE; // Stopped at a break, but no breakpoints.
    }

    bool hitNativeAddressResolved = false;
    bool hitNativeAddressAvailable = false;
    CORDB_ADDRESS hitNativeAddress = 0;

    bool sourceInfoResolved = false;
    std::string sourceFilePath;
    std::string algorithm;
    std::string checksum;
    int32_t sourceReference = 0;
    const auto resolveSourceInfo = [&]() -> void
    {
        if (sourceInfoResolved)
        {
            return;
        }

        sourceInfoResolved = true;
        DebugInfo::GetSourceFile(globalFileIndex, sourceFilePath, algorithm, checksum);
        sourceReference = 0;
        SourceReference::GetSourceReference(globalFileIndex, sourceReference, sourceFilePath);
    };

    // Only one source breakpoint is active per line:column pair; iterate the breakpoints to find all
    // matching active source breakpoints and add them to hitBreakpointIds.
    std::string output;
    for (ManagedSourceBreakpoint &b : bList)
    {
        for (ResolvedSourceBreakpoint &resolvedBreakpoint : b.resolvedBreakpoints)
        {
            if (!resolvedBreakpoint.IsSameLocation(hitModAddress, hitMethodToken, hitIlOffset))
            {
                continue;
            }

            if (!hitNativeAddressResolved)
            {
                hitNativeAddressResolved = true;
                hitNativeAddressAvailable =
                    SUCCEEDED(MetadataHelpers::GetNativeAddress(trHitFunction, hitIlOffset, hitNativeAddress));
            }

            if (hitNativeAddressAvailable && hitNativeAddress != resolvedBreakpoint.nativeAddress)
            {
                resolvedBreakpoint.nativeAddress = hitNativeAddress;
                resolveSourceInfo();

                Breakpoint breakpoint;
                b.ToBreakpoint(breakpoint, sourceFilePath, sourceReference, &algorithm, &checksum);
                breakpoint.instructionReference = MetadataHelpers::AddrToString(resolvedBreakpoint.nativeAddress);
                DAP::EmitBreakpointEvent({BreakpointEventReason::Changed, std::move(breakpoint)});
            }

            if (!b.condition.empty())
            {
                output.clear();
                if (FAILED(hr = BreakpointHelpers::IsEnableByCondition(pThread, b.condition, output)) || hr == S_FALSE)
                {
                    continue;
                }

                if (!output.empty())
                {
                    resolveSourceInfo();

                    Breakpoint breakpoint;
                    b.ToBreakpoint(breakpoint, sourceFilePath, sourceReference, &algorithm, &checksum);
                    breakpoint.instructionReference = MetadataHelpers::AddrToString(resolvedBreakpoint.nativeAddress);
                    breakpoint.message.reserve(conditionEvaluationErrorMessage.size() +
                                               b.condition.size() +
                                               conditionErrorDetailsPrefix.size() +
                                               output.size() +
                                               conditionErrorLocationPrefix.size() +
                                               sourceFilePath.size() +
                                               conditionErrorLocationMaxChars);
                    breakpoint.message.assign(conditionEvaluationErrorMessage);
                    breakpoint.message += b.condition;
                    breakpoint.message += conditionErrorDetailsPrefix;
                    breakpoint.message += output;
                    breakpoint.message += conditionErrorLocationPrefix;
                    breakpoint.message += sourceFilePath;
                    breakpoint.message += ':';
                    AppendInteger(breakpoint.message, b.lineNum);
                    breakpoint.message += ':';
                    AppendInteger(breakpoint.message, b.columnNum);
                    breakpoint.message += '\n';
                    DAP::EmitOutputEvent({OutputCategory::StdErr, breakpoint.message});
                    DAP::EmitBreakpointEvent({BreakpointEventReason::Changed, std::move(breakpoint)});
                    b.condition.clear();
                }
            }

            ++*b.hitCount;

            if (!BreakpointHelpers::IsEnableByHitCondition(*b.hitCount, b.hitCondition))
            {
                continue;
            }

            if (!b.logMessage.empty())
            {
                if (b.logMessageParts.empty())
                {
                    EvalTextHelpers::CreateTextWithEvalParts(b.logMessage, b.logMessageParts);
                    EvalTextHelpers::ApplyInterpolationFormats(b.logMessageParts);
                    b.specialTokensMask = GetSpecialTokensMask(b.logMessageParts);
                }

                resolveSourceInfo();

                std::string message;
                if (b.specialTokensMask != 0U)
                {
                    std::vector<std::pair<std::string, bool>> expandedLogMessageParts;
                    ExpandLogMessageTokens(b, pThread, trFrame, sourceFilePath, resolvedBreakpoint.nativeAddress,
                                           expandedLogMessageParts);
                    EvalTextHelpers::BuildTextWithEval(pThread, nullptr, expandedLogMessageParts, message);
                }
                else
                {
                    EvalTextHelpers::BuildTextWithEval(pThread, nullptr, b.logMessageParts, message);
                }

                message += '\n';
                OutputEvent event(OutputCategory::Console, std::move(message));
                event.source = Source(sourceFilePath, sourceReference);
                if (!algorithm.empty() && !checksum.empty())
                {
                    event.source.checksums.emplace_back(algorithm, checksum);
                }
                event.line = b.lineNum;
                event.column = b.columnNum;
                DAP::EmitOutputEvent(event);
                continue;
            }

            hitBreakpointIds.emplace_back(b.id);
        }
    }

    return hitBreakpointIds.empty() ? S_FALSE : S_OK; // S_FALSE - stopped at a break, but the breakpoint was not found.
}

HRESULT ManagedCallbackLoadModule(ICorDebugModule *pModule)
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    HRESULT hr = S_OK;
    CORDB_ADDRESS modAddress = 0;
    IfFailRet(pModule->GetBaseAddress(&modAddress));

    for (auto &[initialPathToSource, initialBreakpoints] : GetSourceBreakpointMapping())
    {
        for (auto &initialBreakpoint : initialBreakpoints)
        {
            if (BindInModule(initialBreakpoint, initialPathToSource, modAddress) != S_OK)
            {
                continue;
            }

            Breakpoint breakpoint;
            ToBreakpoint(initialBreakpoint, initialPathToSource, breakpoint);
            DAP::EmitBreakpointEvent({BreakpointEventReason::Changed, std::move(breakpoint)});
        }
    }

    return S_OK;
}

HRESULT ManagedCallbackUnloadModule(ICorDebugModule *pModule)
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    HRESULT hr = S_OK;
    CORDB_ADDRESS modAddress = 0;
    IfFailRet(pModule->GetBaseAddress(&modAddress));

    for (auto &[initialPathToSource, initialBreakpoints] : GetSourceBreakpointMapping())
    {
        for (auto &initialBreakpoint : initialBreakpoints)
        {
            auto &bindings = initialBreakpoint.bindings;
            const auto removed = std::remove_if(bindings.begin(), bindings.end(),
                                                [&](const ManagedSourceBreakpointMapping::Binding &binding)
            {
                if (binding.globalFileIndex.modAddress != modAddress)
                {
                    return false;
                }

                RemoveBound(initialBreakpoint.id, binding);
                return true;
            });
            if (removed == bindings.end())
            {
                continue;
            }

            bindings.erase(removed, bindings.end());

            Breakpoint breakpoint;
            if (bindings.empty())
            {
                initialBreakpoint.Reset();
                breakpoint.id = initialBreakpoint.id;
                breakpoint.verified = false;
                breakpoint.message = "Breakpoint reset at module unload.";
            }
            else
            {
                ToBreakpoint(initialBreakpoint, initialPathToSource, breakpoint);
            }

            DAP::EmitBreakpointEvent({BreakpointEventReason::Changed, std::move(breakpoint)});
        }
    }

    return S_OK;
}

HRESULT ManagedCallbackUpdateModule(ICorDebugModule *pModule)
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    HRESULT hr = S_OK;
    CORDB_ADDRESS modAddress = 0;
    IfFailRet(pModule->GetBaseAddress(&modAddress));

    for (auto &[initialPathToSource, initialBreakpoints] : GetSourceBreakpointMapping())
    {
        for (auto &initialBreakpoint : initialBreakpoints)
        {
            auto &bindings = initialBreakpoint.bindings;
            const auto removed = std::remove_if(bindings.begin(), bindings.end(),
                                                [&](const ManagedSourceBreakpointMapping::Binding &binding)
            {
                if (binding.globalFileIndex.modAddress != modAddress)
                {
                    return false;
                }

                RemoveBound(initialBreakpoint.id, binding);
                return true;
            });
            const bool wasBound = removed != bindings.end();
            bindings.erase(removed, bindings.end());

            if (BindInModule(initialBreakpoint, initialPathToSource, modAddress) != S_OK && !wasBound)
            {
                continue;
            }

            Breakpoint breakpoint;
            ToBreakpoint(initialBreakpoint, initialPathToSource, breakpoint);
            DAP::EmitBreakpointEvent({BreakpointEventReason::Changed, std::move(breakpoint)});
        }
    }

    return S_OK;
}

HRESULT SetSourceBreakpoints(bool haveProcess, const Source &source,
                             const std::vector<SourceBreakpoint> &sourceBreakpoints,
                             std::vector<Breakpoint> &breakpoints, const FunctionRef<uint32_t()> &getId)
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    breakpoints.reserve(breakpoints.size() + sourceBreakpoints.size());

    SourceBreakpointMappingById &sourceBreakpointMapping = GetSourceBreakpointMapping();

    HRESULT hr = S_OK;
    if (sourceBreakpoints.empty())
    {
        const auto it = sourceBreakpointMapping.find(source.path);
        if (it != sourceBreakpointMapping.cend())
        {
            for (auto &initialBreakpoint : it->second)
            {
                Breakpoint breakpoint;
                breakpoint.id = initialBreakpoint.id;
                breakpoint.verified = initialBreakpoint.IsResolved();
                const BreakpointEvent event(BreakpointEventReason::Removed, std::move(breakpoint));
                DAP::EmitBreakpointEvent(event);

                UnbindAll(initialBreakpoint);
            }
            sourceBreakpointMapping.erase(it);
        }
        return S_OK;
    }

    auto &breakpointsInSource = sourceBreakpointMapping[source.path];
    // Note, unlike before column support was added, an IDE may provide multiple breakpoints
    // on one line (with different columns). Key the requested breakpoints by the (line, column) pair
    // to tell them apart. The value is filled below with the mapping of the already known breakpoint,
    // so a nullptr value means that the breakpoint is new.
    // A sorted vector with unique keys is used instead of a hash map: it needs a single allocation
    // and no per-node memory, and binary search is fast enough for the small number of requests.
    using RequestedBreakpoint = std::pair<LineColumn, ManagedSourceBreakpointMapping *>;
    std::vector<RequestedBreakpoint> breakpointsInSourceMap;
    breakpointsInSourceMap.reserve(sourceBreakpoints.size());
    for (const auto &sb : sourceBreakpoints)
    {
        breakpointsInSourceMap.emplace_back(LineColumn(sb.line, sb.column), nullptr);
    }
    std::sort(breakpointsInSourceMap.begin(), breakpointsInSourceMap.end(),
              [](const RequestedBreakpoint &lhs, const RequestedBreakpoint &rhs)
    {
        return lhs.first < rhs.first;
    });
    breakpointsInSourceMap.erase(std::unique(breakpointsInSourceMap.begin(), breakpointsInSourceMap.end(),
                                             [](const RequestedBreakpoint &lhs, const RequestedBreakpoint &rhs)
    {
        return lhs.first == rhs.first;
    }),
                                 breakpointsInSourceMap.end());

    const auto findRequested =
        [&breakpointsInSourceMap](const LineColumn &key) -> std::vector<RequestedBreakpoint>::iterator
    {
        const auto it = std::lower_bound(breakpointsInSourceMap.begin(), breakpointsInSourceMap.end(), key,
                                         [](const RequestedBreakpoint &entry, const LineColumn &value)
        {
            return entry.first < value;
        });
        return (it != breakpointsInSourceMap.end() && it->first == key) ? it : breakpointsInSourceMap.end();
    };

    // Remove old breakpoints
    for (auto it = breakpointsInSource.begin(); it != breakpointsInSource.end();)
    {
        ManagedSourceBreakpointMapping &initialBreakpoint = *it;
        // Note, we don't remove the breakpoint in case `condition`, `hitCondition` or `logMessage` changed,
        // we only change these fields in the resolved breakpoint.
        const auto mapIt =
            findRequested(LineColumn(initialBreakpoint.breakpoint.line, initialBreakpoint.breakpoint.column));
        if (mapIt == breakpointsInSourceMap.end())
        {
            Breakpoint breakpoint;
            breakpoint.id = initialBreakpoint.id;
            breakpoint.verified = initialBreakpoint.IsResolved();
            const BreakpointEvent event(BreakpointEventReason::Removed, std::move(breakpoint));
            DAP::EmitBreakpointEvent(event);

            UnbindAll(initialBreakpoint);
            it = breakpointsInSource.erase(it);
        }
        else
        {
            assert(mapIt->second == nullptr);
            mapIt->second = &initialBreakpoint;
            ++it;
        }
    }

    // Note, DAP requires that "sourceBreakpoints" and "functionBreakpoints" must have the same indexes for the same
    // breakpoints.

    const auto setUnresolvedMessage = [haveProcess](Breakpoint &breakpoint)
    {
        breakpoint.message =
            haveProcess ? "The breakpoint will not currently be hit. No symbols have been loaded for this document."
                        : "The breakpoint is pending and will be resolved when debugging starts.";
    };

    for (const auto &sb : sourceBreakpoints)
    {
        Breakpoint breakpoint;

        const auto b = findRequested(LineColumn(sb.line, sb.column));
        if (b == breakpointsInSourceMap.end() || b->second == nullptr)
        {
            // New breakpoint
            ManagedSourceBreakpointMapping initialBreakpoint;
            initialBreakpoint.breakpoint = sb;
            initialBreakpoint.id = getId();
            initialBreakpoint.sourceReference = source.sourceReference;
            initialBreakpoint.checksums = source.checksums;

            if (haveProcess)
            {
                BindInAllModules(initialBreakpoint, source.path);
            }

            ToBreakpoint(initialBreakpoint, source.path, breakpoint);
            if (!initialBreakpoint.IsResolved())
            {
                setUnresolvedMessage(breakpoint);
            }

            breakpointsInSource.push_back(std::move(initialBreakpoint));
        }
        else
        {
            ManagedSourceBreakpointMapping &initialBreakpoint = *b->second;
            initialBreakpoint.breakpoint.condition = sb.condition;
            initialBreakpoint.breakpoint.hitCondition = sb.hitCondition;
            initialBreakpoint.breakpoint.logMessage = sb.logMessage;

            if (initialBreakpoint.IsResolved())
            {
                // Existing breakpoint
                bool changedCondition = false;
                bool changedHitCondition = false;
                bool changedLogMessage = false;
                ForEachBound(initialBreakpoint, [&](ManagedSourceBreakpoint &bp)
                {
                    changedCondition = changedCondition || bp.condition != initialBreakpoint.breakpoint.condition;
                    changedHitCondition =
                        changedHitCondition || bp.hitCondition != initialBreakpoint.breakpoint.hitCondition;
                    const bool bpChangedLogMessage = bp.logMessage != initialBreakpoint.breakpoint.logMessage;
                    changedLogMessage = changedLogMessage || bpChangedLogMessage;
                    bp.condition = initialBreakpoint.breakpoint.condition;
                    bp.hitCondition = initialBreakpoint.breakpoint.hitCondition;
                    bp.logMessage = initialBreakpoint.breakpoint.logMessage;
                    if (bpChangedLogMessage)
                    {
                        bp.logMessageParts.clear();
                        bp.logMessageParts.shrink_to_fit();
                        bp.specialTokensMask = 0;
                    }
                });

                ToBreakpoint(initialBreakpoint, source.path, breakpoint);
                if (changedCondition || changedHitCondition || changedLogMessage)
                {
                    std::string changed;

                    if (changedCondition)
                    {
                        changed = "condition";
                    }
                    if (changedHitCondition)
                    {
                        if (changedCondition)
                        {
                            changed += ", ";
                        }
                        changed += "hitCondition";
                    }
                    if (changedLogMessage)
                    {
                        if (changedCondition || changedHitCondition)
                        {
                            changed += ", ";
                        }
                        changed += "logMessage";
                    }

                    breakpoint.message = "Breakpoint " + changed + " changed.";
                    const BreakpointEvent event(BreakpointEventReason::Changed, breakpoint);
                    DAP::EmitBreakpointEvent(event);
                    breakpoint.message.clear();
                }
            }
            else
            {
                // Was already added, but was not yet resolved.
                if (haveProcess)
                {
                    BindInAllModules(initialBreakpoint, source.path);
                }

                ToBreakpoint(initialBreakpoint, source.path, breakpoint);
                if (!initialBreakpoint.IsResolved())
                {
                    setUnresolvedMessage(breakpoint);
                }
            }
        }

        breakpoints.push_back(std::move(breakpoint));
    }

    return S_OK;
}

#ifdef DEBUG_INTERNAL_TESTS
size_t GetBreakpointsCount()
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    size_t count = 0;

    for (const auto &fileResolvedBreakpoints : GetSourceResolvedBreakpoints())
    {
        for (const auto &lineResolvedBreakpoints : fileResolvedBreakpoints.second)
        {
            for (const auto &managedSourceBreakpoint : lineResolvedBreakpoints.second)
            {
                count += managedSourceBreakpoint.resolvedBreakpoints.size();
            }
        }
    }

    return count;
}
#endif // DEBUG_INTERNAL_TESTS

void Initialize()
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    GetSourceResolvedBreakpoints().clear();
    GetSourceBreakpointMapping().clear();
}

void Cleanup()
{
    const std::scoped_lock lock(GetBreakpointsMutex());

    GetSourceResolvedBreakpoints().clear();
    // Reset the resolved breakpoints state.
    for (auto &sourceBreakpoints : GetSourceBreakpointMapping())
    {
        for (auto &bp : sourceBreakpoints.second)
        {
            bp.Reset();
        }
    }
}

} // namespace DNCDbg::SourceBreakpoints
