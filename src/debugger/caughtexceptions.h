// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#ifndef DEBUGGER_CAUGHTEXCEPTIONS_H
#define DEBUGGER_CAUGHTEXCEPTIONS_H

#include <cor.h>
#include <cordebug.h>
#ifdef FEATURE_PAL
#include <specstrings_undef.h>
#endif

#include "types/protocol.h"
#include "types/types.h"
#include <chrono>
#include <string>

// Counts the exceptions that reached user code and were caught, per source line they came from.
namespace DNCDbg::CaughtExceptions
{

inline constexpr std::chrono::milliseconds ReportInterval{250};

// Follows one exception of the thread through its callbacks. The rethrow flag marks an exception thrown again by
// ExceptionDispatchInfo.Throw() (for example, by `await`), which was already counted where it was thrown first.
void Track(ICorDebugThread *pThread, DWORD tid, ExceptionCallbackType eventType, const std::string &excType,
           bool rethrow);
void ExitThread(DWORD tid);

// Sends the lines changed since the last report to the client.
void Report();
[[nodiscard]] bool HasUnreported();

void Cleanup();

} // namespace DNCDbg::CaughtExceptions

#endif // DEBUGGER_CAUGHTEXCEPTIONS_H
