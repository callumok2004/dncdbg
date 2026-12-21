// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#ifndef DEBUGGER_STEPPERS_RETURNVALUES_H
#define DEBUGGER_STEPPERS_RETURNVALUES_H

#include <cor.h>
#include <cordebug.h>
#ifdef FEATURE_PAL
#include <specstrings_undef.h>
#endif

#include "types/types.h"
#include "utils/function_ref.h"
#include <string>

// Collects the values returned by the calls executed during a step.

namespace dncdbg::ReturnValues
{

// Drops the collected values and arms the calls of the statement the step starts from.
void Arm(ICorDebugThread *pThread, ICorDebugFrame *pFrame);

// Returns S_IGNORE if the breakpoint belongs to the return values collector. An evaluation cancels the active steppers,
// `evaluated` is set if the step must be armed again.
HRESULT ManagedCallbackBreakpoint(ICorDebugThread *pThread, ICorDebugBreakpoint *pBreakpoint, bool &evaluated);

// Collects the value of the call the step has just returned from.
void ManagedCallbackStepComplete(ICorDebugThread *pThread);

void Disarm();
void Clear();

bool HasValues(ThreadId threadId);

using ValueCallback = FunctionRef<void(const std::string &name, const std::string &type, const std::string &value,
                                        ICorDebugValue *pValue)>;
void ForEach(ThreadId threadId, ValueCallback callback);

} // namespace dncdbg::ReturnValues

#endif // DEBUGGER_STEPPERS_RETURNVALUES_H
