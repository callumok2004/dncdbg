// Distributed under the MIT License.
// See the LICENSE file in the project root for more information.

#include "debugger/steppers/returnvalues.h"
#include "debugger/threads.h"
#include "debugger/valueprint.h"
#include "debuginfo/debuginfo.h"
#include "metadata/helpers.h"
#include "utils/hresult.h"
#include "utils/torelease.h"
#include "utils/utf.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>
#include <vector>

namespace DNCDbg::ReturnValues
{

namespace
{

constexpr size_t maxCalls = 64;
constexpr size_t maxValues = 32;
constexpr ULONG maxNameLength = 1024;

struct ArmedCall
{
    ToRelease<ICorDebugFunctionBreakpoint> trBreakpoint;
    uint32_t ilOffset{0};
    CORDB_ADDRESS frameEnd{0};
    std::string name;
    bool collected{false};
};

struct ReturnedValue
{
    std::string name;
    std::string type;
    std::string value;
    bool isStructure{false};
    ToRelease<ICorDebugValue> trValue;
};

struct State
{
    std::mutex mutex;
    int threadId{0};
    std::vector<ArmedCall> calls;
    std::vector<ReturnedValue> values;
};

State &GetState()
{
    static State state;
    return state;
}

size_t OperandSize(const std::vector<BYTE> &code, size_t &pos, BYTE opcode)
{
    if (opcode == 0xFE)
    {
        if (pos >= code.size())
        {
            return 0;
        }
        const BYTE extended = code[pos++];
        if (extended == 0x06 || extended == 0x07 || extended == 0x15 || extended == 0x16 || extended == 0x1C)
        {
            return 4;
        }
        if (extended >= 0x09 && extended <= 0x0E)
        {
            return 2;
        }
        return (extended == 0x12 || extended == 0x19) ? 1 : 0;
    }
    if (opcode == 0x45) // switch
    {
        uint32_t count = 0;
        if (pos + sizeof(count) > code.size())
        {
            return code.size();
        }
        std::memcpy(&count, code.data() + pos, sizeof(count));
        return sizeof(count) + (static_cast<size_t>(count) * 4);
    }
    if ((opcode >= 0x0E && opcode <= 0x13) || opcode == 0x1F || (opcode >= 0x2B && opcode <= 0x37) || opcode == 0xDE)
    {
        return 1;
    }
    if (opcode == 0x21 || opcode == 0x23)
    {
        return 8;
    }
    if (opcode == 0x20 || opcode == 0x22 || (opcode >= 0x27 && opcode <= 0x29) || (opcode >= 0x38 && opcode <= 0x44) ||
        (opcode >= 0x6F && opcode <= 0x75) || opcode == 0x79 || (opcode >= 0x7B && opcode <= 0x81) || opcode == 0x8C ||
        opcode == 0x8D || opcode == 0x8F || (opcode >= 0xA3 && opcode <= 0xA5) || opcode == 0xC2 || opcode == 0xC6 ||
        opcode == 0xD0 || opcode == 0xDD)
    {
        return 4;
    }
    return 0;
}

std::string GetCallName(IMetaDataImport2 *pMDImport, mdToken token)
{
    if (TypeFromToken(token) == mdtMethodSpec)
    {
        mdToken parent = mdTokenNil;
        if (FAILED(pMDImport->GetMethodSpecProps(token, &parent, nullptr, nullptr)))
        {
            return {};
        }
        token = parent;
    }

    std::array<WCHAR, maxNameLength> szName{};
    ULONG nameSize = 0;
    mdToken typeToken = mdTokenNil;
    if (TypeFromToken(token) == mdtMemberRef)
    {
        if (FAILED(pMDImport->GetMemberRefProps(token, &typeToken, szName.data(), maxNameLength, &nameSize, nullptr, nullptr)))
        {
            return {};
        }
    }
    else if (TypeFromToken(token) == mdtMethodDef)
    {
        if (FAILED(pMDImport->GetMethodProps(token, &typeToken, szName.data(), maxNameLength, &nameSize, nullptr, nullptr,
                                             nullptr, nullptr, nullptr)))
        {
            return {};
        }
    }
    else
    {
        return {};
    }

    std::string name = ToUtf8(szName.data());
    const bool getter = name.rfind("get_", 0) == 0;
    if (getter)
    {
        name.erase(0, 4);
    }

    std::string typeName;
    if ((TypeFromToken(typeToken) == mdtTypeDef || TypeFromToken(typeToken) == mdtTypeRef) &&
        SUCCEEDED(MetadataHelpers::GetFQMDTypeNameByToken(typeToken, pMDImport, typeName)))
    {
        const size_t separator = typeName.find_last_of("./+");
        if (separator != std::string::npos)
        {
            typeName.erase(0, separator + 1);
        }
        typeName.erase(std::min(typeName.find('`'), typeName.size()));
        name.insert(0, typeName + ".");
    }

    return getter ? name : name + "()";
}

HRESULT GetFrameEnd(ICorDebugFrame *pFrame, CORDB_ADDRESS &frameEnd)
{
    CORDB_ADDRESS frameStart = 0;
    return pFrame->GetStackRange(&frameStart, &frameEnd);
}

HRESULT ArmFrame(ICorDebugFrame *pFrame, bool isCaller, std::vector<ArmedCall> &calls)
{
    HRESULT hr = S_OK;
    COR_DEBUG_STEP_RANGE range{};
    IfFailRet(DebugInfo::GetStepRangeFromFrame(pFrame, range));

    CORDB_ADDRESS frameEnd = 0;
    IfFailRet(GetFrameEnd(pFrame, frameEnd));

    ToRelease<ICorDebugFunction> trFunction;
    IfFailRet(pFrame->GetFunction(&trFunction));
    ToRelease<ICorDebugModule> trModule;
    IfFailRet(trFunction->GetModule(&trModule));
    ToRelease<IUnknown> trUnknown;
    IfFailRet(trModule->GetMetaDataInterface(IID_IMetaDataImport2, &trUnknown));
    ToRelease<IMetaDataImport2> trMDImport;
    IfFailRet(trUnknown->QueryInterface(IID_IMetaDataImport2, reinterpret_cast<void **>(&trMDImport)));

    ToRelease<ICorDebugNativeFrame> trNativeFrame;
    IfFailRet(pFrame->QueryInterface(IID_ICorDebugNativeFrame, reinterpret_cast<void **>(&trNativeFrame)));
    ToRelease<ICorDebugCode> trNativeCode;
    IfFailRet(trNativeFrame->GetCode(&trNativeCode));
    ToRelease<ICorDebugCode3> trCode3;
    IfFailRet(trNativeCode->QueryInterface(IID_ICorDebugCode3, reinterpret_cast<void **>(&trCode3)));

    ToRelease<ICorDebugCode> trILCode;
    IfFailRet(trFunction->GetILCode(&trILCode));
    ULONG32 codeSize = 0;
    IfFailRet(trILCode->GetSize(&codeSize));
    std::vector<BYTE> code(codeSize);
    ULONG32 fetched = 0;
    IfFailRet(trILCode->GetCode(0, codeSize, codeSize, code.data(), &fetched));

    size_t pos = 0;
    while (pos < fetched && pos < range.endOffset && calls.size() < maxCalls)
    {
        const size_t start = pos;
        const BYTE opcode = code[pos++];
        const size_t operandSize = OperandSize(code, pos, opcode);

        if (start >= range.startOffset && (opcode == 0x28 || opcode == 0x6F) && pos + sizeof(mdToken) <= fetched) // call, callvirt
        {
            ULONG32 offsetsCount = 0;
            std::array<ULONG32, 8> offsets{};
            if (SUCCEEDED(trCode3->GetReturnValueLiveOffset(static_cast<ULONG32>(start), static_cast<ULONG32>(offsets.size()),
                                                            &offsetsCount, offsets.data())))
            {
                mdToken token = mdTokenNil;
                std::memcpy(&token, code.data() + pos, sizeof(token));
                const std::string name = GetCallName(trMDImport, token);

                for (size_t i = 0; i < std::min<size_t>(offsetsCount, offsets.size()); ++i)
                {
                    ArmedCall call;
                    // The step completes as soon as it returns to the caller, no breakpoint is needed there.
                    if (name.empty() ||
                        (!isCaller && (FAILED(trNativeCode->CreateBreakpoint(offsets.at(i), &call.trBreakpoint)) ||
                                       FAILED(call.trBreakpoint->Activate(TRUE)))))
                    {
                        continue;
                    }
                    call.ilOffset = static_cast<uint32_t>(start);
                    call.frameEnd = frameEnd;
                    call.name = name;
                    calls.push_back(std::move(call));
                }
            }
        }

        pos += operandSize;
    }

    return S_OK;
}

HRESULT Collect(ICorDebugThread *pThread, ArmedCall &call, ReturnedValue &returned)
{
    HRESULT hr = S_OK;
    ToRelease<ICorDebugFrame> trFrame;
    IfFailRet(pThread->GetActiveFrame(&trFrame));
    if (trFrame == nullptr)
    {
        return E_FAIL;
    }

    CORDB_ADDRESS frameEnd = 0;
    IfFailRet(GetFrameEnd(trFrame, frameEnd));
    if (frameEnd != call.frameEnd)
    {
        return E_FAIL; // Recursive call of the same method.
    }

    ToRelease<ICorDebugILFrame3> trILFrame3;
    IfFailRet(trFrame->QueryInterface(IID_ICorDebugILFrame3, reinterpret_cast<void **>(&trILFrame3)));
    ToRelease<ICorDebugValue> trValue;
    IfFailRet(trILFrame3->GetReturnValueForILOffset(call.ilOffset, &trValue));
    if (trValue == nullptr)
    {
        return E_FAIL;
    }

    returned.name = call.name + " returned";
    IfFailRet(MetadataHelpers::GetFQDisplayTypeName(trValue, returned.type));

    CorElementType elementType = ELEMENT_TYPE_END;
    IfFailRet(trValue->GetType(&elementType));
    returned.isStructure = elementType == ELEMENT_TYPE_VALUETYPE;

    // The value itself is neutered as soon as the process continues, only a handle outlives it.
    ToRelease<ICorDebugReferenceValue> trReference;
    BOOL isNull = TRUE;
    if (SUCCEEDED(trValue->QueryInterface(IID_ICorDebugReferenceValue, reinterpret_cast<void **>(&trReference))) &&
        SUCCEEDED(trReference->IsNull(&isNull)) && isNull == FALSE)
    {
        ToRelease<ICorDebugValue> trObject;
        ToRelease<ICorDebugHeapValue2> trHeapValue;
        ToRelease<ICorDebugHandleValue> trHandle;
        if (SUCCEEDED(trReference->Dereference(&trObject)) && trObject != nullptr &&
            SUCCEEDED(trObject->QueryInterface(IID_ICorDebugHeapValue2, reinterpret_cast<void **>(&trHeapValue))) &&
            SUCCEEDED(trHeapValue->CreateHandle(HANDLE_STRONG, &trHandle)))
        {
            returned.trValue = trHandle.Detach();
        }
    }

    // An object is printed on demand, since this could require an evaluation.
    return returned.trValue != nullptr ? S_OK : PrintValue(pThread, trValue, FormatSpecifier::None, returned.value);
}

// Returns true if the value was printed with an evaluation.
bool CollectCall(ICorDebugThread *pThread, ArmedCall &call, std::vector<ReturnedValue> &values)
{
    ReturnedValue returned;
    if (FAILED(Collect(pThread, call, returned)))
    {
        return false;
    }

    call.collected = true;
    if (values.size() == maxValues)
    {
        values.erase(values.begin());
    }
    const bool isStructure = returned.isStructure;
    values.push_back(std::move(returned));
    return isStructure;
}

bool IsSame(IUnknown *pLeft, IUnknown *pRight)
{
    ToRelease<IUnknown> trLeft;
    ToRelease<IUnknown> trRight;
    return SUCCEEDED(pLeft->QueryInterface(IID_IUnknown, reinterpret_cast<void **>(&trLeft))) &&
           SUCCEEDED(pRight->QueryInterface(IID_IUnknown, reinterpret_cast<void **>(&trRight))) &&
           trLeft.GetPtr() == trRight.GetPtr();
}

void DisarmCalls(State &state)
{
    for (ArmedCall &call : state.calls)
    {
        if (call.trBreakpoint != nullptr)
        {
            call.trBreakpoint->Activate(FALSE);
        }
    }
    state.calls.clear();
}

} // unnamed namespace

void Arm(ICorDebugThread *pThread, ICorDebugFrame *pFrame)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    DisarmCalls(state);
    state.values.clear();
    state.threadId = static_cast<int>(Threads::GetId(pThread));

    ToRelease<ICorDebugFrame> trActive;
    if (pFrame == nullptr)
    {
        if (FAILED(pThread->GetActiveFrame(&trActive)) || trActive == nullptr)
        {
            return;
        }
        pFrame = trActive;
    }

    ArmFrame(pFrame, false, state.calls);

    // The step could return to the caller.
    ToRelease<ICorDebugFrame> trCaller;
    if (SUCCEEDED(pFrame->GetCaller(&trCaller)) && trCaller != nullptr)
    {
        ArmFrame(trCaller, true, state.calls);
    }
}

HRESULT ManagedCallbackBreakpoint(ICorDebugThread *pThread, ICorDebugBreakpoint *pBreakpoint, bool &evaluated)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);

    for (ArmedCall &call : state.calls)
    {
        if (call.trBreakpoint == nullptr || !IsSame(call.trBreakpoint, pBreakpoint))
        {
            continue;
        }
        if (static_cast<int>(Threads::GetId(pThread)) == state.threadId)
        {
            evaluated = CollectCall(pThread, call, state.values);
        }
        return S_IGNORE;
    }

    return S_OK;
}

void ManagedCallbackStepComplete(ICorDebugThread *pThread)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);

    if (static_cast<int>(Threads::GetId(pThread)) == state.threadId)
    {
        for (ArmedCall &call : state.calls)
        {
            if (!call.collected)
            {
                CollectCall(pThread, call, state.values);
            }
        }
    }
    DisarmCalls(state);
}

void Disarm()
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    DisarmCalls(state);
}

void Clear()
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    DisarmCalls(state);
    state.values.clear();
}

bool HasValues(ThreadId threadId)
{
    State &state = GetState();
    const std::scoped_lock lock(state.mutex);
    return state.threadId == static_cast<int>(threadId) && !state.values.empty();
}

void ForEach(ThreadId threadId, ValueCallback callback)
{
    // The callback could run an evaluation, so it must be called without the lock.
    std::vector<ReturnedValue> values;
    State &state = GetState();
    {
        const std::scoped_lock lock(state.mutex);
        if (state.threadId != static_cast<int>(threadId))
        {
            return;
        }
        for (const ReturnedValue &returned : state.values)
        {
            ReturnedValue copy;
            copy.name = returned.name;
            copy.type = returned.type;
            copy.value = returned.value;
            if (returned.trValue != nullptr)
            {
                returned.trValue->AddRef();
                copy.trValue = returned.trValue.GetPtr();
            }
            values.push_back(std::move(copy));
        }
    }
    for (const ReturnedValue &returned : values)
    {
        callback(returned.name, returned.type, returned.value, returned.trValue.GetPtr());
    }
}

} // namespace DNCDbg::ReturnValues
