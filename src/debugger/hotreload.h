// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#ifndef DEBUGGER_HOTRELOAD_H
#define DEBUGGER_HOTRELOAD_H

#include <cor.h>
#include <cordebug.h>
#ifdef FEATURE_PAL
#include <specstrings_undef.h>
#endif

#include <string>
#include <vector>

namespace dncdbg::HotReload
{

struct ModuleUpdate
{
    std::string moduleId; // MVID of the updated module
    std::string metadataPath;
    std::string ilPath;
    std::string pdbPath; // complete PDB of the updated module, can be empty
    std::vector<mdMethodDef> updatedMethods;
};

// Applies the updates to all loaded instances of the modules. Updates of modules which are not loaded yet are kept and
// applied during the module load.
HRESULT ApplyUpdates(ICorDebugProcess *pProcess, std::vector<ModuleUpdate> &&updates, std::string &output);

// Should be called by ICorDebugManagedCallback after the module symbols are loaded.
void ManagedCallbackLoadModule(ICorDebugModule *pModule, const std::string &moduleId);

// Cleans up the HotReload internal state. See CleanupDebugSession() in manageddebugger.cpp.
void Cleanup();

} // namespace dncdbg::HotReload

#endif // DEBUGGER_HOTRELOAD_H
