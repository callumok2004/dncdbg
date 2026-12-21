// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#include "debugger/hotreload.h"
#include "debugger/breakpoints/breakpoints.h"
#include "debugger/callbacksqueue.h"
#include "debugger/evaluation/evalhelpers/typeproxy.h"
#include "debugger/evaluation/walkers/walkers.h"
#include "debuginfo/debuginfo.h"
#include "metadata/modules.h"
#include "protocol/dap_events.h"
#include "utils/filesystem.h"
#include "utils/hresult.h"
#include "utils/torelease.h"
#include "utils/utf.h"
#include <cstdint>
#include <fstream>
#include <mutex>
#include <sstream>
#include <utility>

namespace dncdbg::HotReload
{

namespace
{

std::mutex &GetUpdatesMutex()
{
    static std::mutex updatesMutex;
    return updatesMutex;
}

// All updates of the debug session in the order they were made, so a module loaded later (or loaded once more) can catch up.
std::vector<ModuleUpdate> &GetUpdates()
{
    static std::vector<ModuleUpdate> updates;
    return updates;
}

bool ReadFile(const std::string &path, std::vector<BYTE> &data)
{
#ifdef _WIN32
    std::ifstream file(ToUtf16(path).c_str(), std::ios::binary | std::ios::ate);
#else
    std::ifstream file(path, std::ios::binary | std::ios::ate);
#endif // _WIN32
    if (!file.is_open())
    {
        return false;
    }

    const std::streamoff size = file.tellg();
    if (size <= 0)
    {
        return false;
    }

    data.resize(static_cast<size_t>(size));
    file.seekg(0, std::ios::beg);
    return static_cast<bool>(file.read(reinterpret_cast<char *>(data.data()), static_cast<std::streamsize>(size)));
}

HRESULT ApplyToModule(ICorDebugModule *pModule, const ModuleUpdate &update)
{
    HRESULT hr = S_OK;

    std::vector<BYTE> metadata;
    std::vector<BYTE> il;
    if (!ReadFile(update.metadataPath, metadata) || !ReadFile(update.ilPath, il))
    {
        return E_INVALIDARG;
    }

    ToRelease<ICorDebugModule2> trModule2;
    IfFailRet(pModule->QueryInterface(IID_ICorDebugModule2, reinterpret_cast<void **>(&trModule2)));

    const std::vector<std::pair<mdMethodDef, uint32_t>> replaced = DebugInfo::GetMethodVersions(pModule, update.updatedMethods);

    IfFailRet(trModule2->ApplyChanges(static_cast<ULONG>(metadata.size()), metadata.data(),
                                      static_cast<ULONG>(il.size()), il.data()));

    if (!update.pdbPath.empty())
    {
        DebugInfo::UpdateModuleSymbols(pModule, update.pdbPath, replaced);
    }

    // Both cache data of the module metadata.
    TypeProxy::ManagedCallbackUnloadModule(pModule);
    Walkers::ManagedCallbackUnloadModule(pModule);
    Walkers::ManagedCallbackLoadModule(pModule);

    return S_OK;
}

std::string DescribeFailure(const ModuleUpdate &update, HRESULT hr)
{
    std::ostringstream ss;
    ss << "Could not apply the changes to " << GetFileName(update.metadataPath) << ", error 0x" << std::hex
       << static_cast<uint32_t>(hr) << '.';
    return ss.str();
}

} // unnamed namespace

HRESULT ApplyUpdates(ICorDebugProcess *pProcess, std::vector<ModuleUpdate> &&updates, std::string &output)
{
    HRESULT hr = S_OK;
    const std::scoped_lock lock(GetUpdatesMutex());

    // Changes can be applied to a synchronized process only.
    BOOL running = FALSE;
    IfFailRet(pProcess->IsRunning(&running));
    if (running == TRUE)
    {
        IfFailRet(pProcess->Stop(0));
    }

    for (auto &update : updates)
    {
        std::vector<ToRelease<ICorDebugModule>> modules;
        DebugInfo::GetModulesById(update.moduleId, modules);

        for (const auto &trModule : modules)
        {
            const HRESULT applyResult = ApplyToModule(trModule, update);
            if (FAILED(applyResult))
            {
                output = DescribeFailure(update, applyResult);
                hr = applyResult;
                break;
            }

            Breakpoints::ManagedCallbackUpdateModule(trModule);
        }

        if (FAILED(hr))
        {
            break;
        }

        GetUpdates().emplace_back(std::move(update));
    }

    if (running == TRUE)
    {
        pProcess->Continue(0);
    }

    return hr;
}

void ManagedCallbackLoadModule(ICorDebugModule *pModule, const std::string &moduleId)
{
    const std::scoped_lock lock(GetUpdatesMutex());

    for (const auto &update : GetUpdates())
    {
        if (update.moduleId != moduleId)
        {
            continue;
        }

        const HRESULT hr = ApplyToModule(pModule, update);
        if (FAILED(hr))
        {
            DAP::EmitOutputEvent({OutputCategory::StdErr, DescribeFailure(update, hr) + '\n'});
            return;
        }
    }
}

void Cleanup()
{
    const std::scoped_lock lock(GetUpdatesMutex());
    GetUpdates().clear();
}

} // namespace dncdbg::HotReload
