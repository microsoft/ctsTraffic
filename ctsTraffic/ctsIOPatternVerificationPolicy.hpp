/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// cpp headers
#include <cstdint>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOPatternBufferPolicy.hpp"
#include "ctsIOTask.hpp"
// wil headers always included last
#include <wil/result.h>

//
// Verification policies for ctsIoPatternTcp (see ctsIoPattern_BehaviorContract.md section 9.4)
// - neither allocates nor owns storage; VerifyData borrows the process-wide send pattern
//
namespace ctsTraffic
{
class ctsIoPatternVerifyNone
{
public:
    static constexpr bool c_verifiesData = false;

    [[nodiscard]] static constexpr uint32_t ExpectedReceiveOffset() noexcept
    {
        return 0;
    }

    [[nodiscard]] static constexpr bool Verify(const ctsTask&, uint32_t) noexcept
    {
        return true;
    }
};

class ctsIoPatternVerifyData
{
public:
    static constexpr bool c_verifiesData = true;

    explicit ctsIoPatternVerifyData(const ctsIoPatternSharedBuffers& shared) noexcept :
        m_pattern{shared.m_sendBuffer},
        m_sharedSize{shared.m_sharedBufferSize}
    {
        CTS_FAIL_FAST_IF_MSG(!m_pattern, "ctsIoPatternVerifyData: null send pattern buffer");
    }

    // the send-pattern offset the next received byte must match;
    // the engine stamps it into m_expectedPatternOffset of every payload receive (ctsIOPattern.cpp:714)
    // post-parity PP11: one running offset allows only one receive in flight (ctsConfig rejects more)
    [[nodiscard]] uint32_t ExpectedReceiveOffset() const noexcept
    {
        return m_receiveOffset;
    }

    // returns false on a data mismatch (after printing the corruption message)
    // the offset advances on a match and on a mismatch (ctsIOPattern.cpp:491-492)
    // only a tracked Recv is verified; anything else returns true with no advance
    [[nodiscard]] bool Verify(const ctsTask& task, uint32_t bytes) noexcept
    {
        if (ctsTaskAction::Recv != task.m_ioAction || !task.m_trackIo)
        {
            return true;
        }

        CTS_FAIL_FAST_IF_MSG(
            task.m_expectedPatternOffset != m_receiveOffset,
            "ctsIoPatternVerifyData::Verify: ctsTask (%p) expected_pattern_offset (%u) does not match the current pattern_offset (%u)",
            &task, task.m_expectedPatternOffset, m_receiveOffset);

        if (bytes == 0)
        {
            return true;
        }

        CTS_FAIL_FAST_IF_MSG(
            static_cast<uint64_t>(m_receiveOffset) + bytes > m_sharedSize,
            "ctsIoPatternVerifyData::Verify: pattern offset (%u) + bytes (%u) exceeds the shared buffer size (%u)",
            m_receiveOffset, bytes, m_sharedSize);

        // RtlCompareMemory returns the first offset at which the buffers differ (ctsIOPattern.cpp:752-760)
        const char* const patternBuffer = m_pattern + m_receiveOffset;
        const char* const receivedBuffer = task.m_buffer + task.m_bufferOffset;
        const size_t lengthMatched = RtlCompareMemory(patternBuffer, receivedBuffer, bytes);
        const bool matched = lengthMatched == bytes;
        if (!matched)
        {
            ctsConfig::PrintErrorInfo(
                L"ctsIOPattern found data corruption: detected an invalid byte pattern in the returned buffer (length %u): "
                L"buffer received (%p), expected buffer pattern (%p) - mismatch from expected pattern at offset (%Iu) [expected 32-bit value '0x%x' didn't match '0x%x']",
                bytes,
                receivedBuffer,
                patternBuffer,
                lengthMatched,
                patternBuffer[lengthMatched],
                receivedBuffer[lengthMatched]);
        }

        m_receiveOffset = (m_receiveOffset + bytes) % ctsIoPatternSharedBuffers::c_patternOffsetLimit;
        return matched;
    }

private:
    const char* m_pattern = nullptr;
    uint32_t m_sharedSize = 0;
    uint32_t m_receiveOffset = 0;
};

// a shared receive cannot be verified (ctsIOPattern.cpp:226-228); the engine must static_assert this
template <typename Buffers, typename Verification>
inline constexpr bool ctsIoPatternIsValidBufferVerification =
    !(Buffers::c_sharedReceive && Verification::c_verifiesData);
} // namespace ctsTraffic
