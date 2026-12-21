// Copyright (c) 2017-2025 Samsung Electronics Co., Ltd.
// Copyright (c) 2026 Mikhail Kurinnoi
// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#ifndef DEBUGINFO_DEBUGINFO_H
#define DEBUGINFO_DEBUGINFO_H

#include <cor.h>
#include <cordebug.h>
#ifdef FEATURE_PAL
#include <specstrings_undef.h>
#endif

#include "debuginfo/pdb.h"
#include "types/protocol.h"
#include "types/types.h"
#include "utils/function_ref.h"
#include "utils/torelease.h"
#include "utils/utf.h"
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace DNCDbg::DebugInfo
{

HRESULT ResolveBreakpoint(CORDB_ADDRESS modAddress, const Source &source, int32_t sourceLine, int32_t sourceColumn,
                          PDB::GlobalFileIndex *pGlobalFileIndex, std::vector<PDB::ResolvedBreakpoint> &resolvedPoints,
                          bool *pExact = nullptr);

using PDBInfoCallback = FunctionRef<HRESULT(const PDBInfo &)>;

HRESULT GetPDBInfo(CORDB_ADDRESS modAddress, PDBInfoCallback cb);
HRESULT GetEachPDBInfo(PDBInfoCallback cb);

// Hot reload replaces the symbols of a module, while frames can still execute the previous versions of its methods.
// Functions below with the `version` argument read the symbols of that method version, 0 means the latest one.
uint32_t GetReplacedVersion(ICorDebugFunction *pFunction);
HRESULT GetPDBInfo(CORDB_ADDRESS modAddress, mdMethodDef methodToken, uint32_t version, PDBInfoCallback cb);

void GetModulesById(const std::string &moduleId, std::vector<ToRelease<ICorDebugModule>> &modules);
std::vector<std::pair<mdMethodDef, uint32_t>> GetMethodVersions(ICorDebugModule *pModule,
                                                                const std::vector<mdMethodDef> &methodTokens);
HRESULT UpdateModuleSymbols(ICorDebugModule *pModule, const std::string &pdbPath,
                            const std::vector<std::pair<mdMethodDef, uint32_t>> &replacedMethods);

HRESULT GetStepRangeFromCurrentIP(ICorDebugThread *pThread, COR_DEBUG_STEP_RANGE &range);
HRESULT GetStepRangeFromFrame(ICorDebugFrame *pFrame, COR_DEBUG_STEP_RANGE &range);

void TryLoadModuleSymbols(ICorDebugModule *pModule, Module &module);
void UnloadModuleSymbols(ICorDebugModule *pModule);

HRESULT GetFrameNamedLocalVariable(ICorDebugModule *pModule, mdMethodDef methodToken, uint32_t ilOffset,
                                   uint32_t localIndex, WSTRING &localName, uint32_t version = 0);

bool IsHoistedLocalInScope(ICorDebugModule *pModule, mdMethodDef methodToken, uint32_t ilOffset,
                           uint32_t hoistedLocalIndex, uint32_t version = 0);

HRESULT GetLocalConstants(ICorDebugModule *pModule, mdMethodDef methodToken, uint32_t ilOffset,
                          std::vector<PDB::LocalConstant> &constants, uint32_t version = 0);

HRESULT GetNextUserCodeILOffset(ICorDebugModule *pModule, mdMethodDef methodToken, uint32_t ilOffset,
                                uint32_t &ilNextOffset, uint32_t version = 0);
HRESULT GetNextUserCodeILOffset(ICorDebugFrame *pFrame, uint32_t &ilOffset, uint32_t &ilNextOffset);

HRESULT GetSequencePointByILOffset(CORDB_ADDRESS modAddress, mdMethodDef methodToken, uint32_t ilOffset,
                                   PDB::SequencePoint &sequencePoint, uint32_t version = 0);
HRESULT GetSequencePointByFrame(ICorDebugFrame *pFrame, PDB::SequencePoint &sequencePoint,
                                PDB::GlobalFileIndex *pGlobalFileIndex = nullptr);

HRESULT GetSourceFile(const PDB::GlobalFileIndex &globalFileIndex, std::string &sourceFilePath, std::string &algorithm,
                      std::string &checksum);

bool IsStateMachineKickoffMethod(ICorDebugFunction *pFunction);
HRESULT GetStateMachineKickoffMethod(ICorDebugModule *pModule, mdMethodDef moveNextMethodToken,
                                     mdMethodDef &kickoffMethodToken);

HRESULT GetImportsAndAliases(ICorDebugModule *pModule, mdMethodDef methodToken, uint32_t ilOffset,
                             std::unordered_map<PDB::ImportsKind, std::vector<PDB::Imports>> &pdbImports);

HRESULT GetSourceContent(const Source &source, std::string &sourceContent);

void GetLoadedSources(std::vector<Source> &sources);

HRESULT GetBreakpointLocations(const Source &source, const BreakpointLocation &rangeToSearch,
                               std::vector<BreakpointLocation> &locations);

// Initializes the DebugInfo internal state. See InitializeDebugSession() in manageddebugger.cpp.
void Initialize();
// Cleans up the DebugInfo internal state. See CleanupDebugSession() in manageddebugger.cpp.
void Cleanup();

} // namespace DNCDbg::DebugInfo

#endif // DEBUGINFO_DEBUGINFO_H
