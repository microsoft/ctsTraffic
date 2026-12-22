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
#include <cstring>
#include <span>
#include <vector>
// ctl headers
#include <ctFailfast.hpp>

namespace ctsTraffic::details::pattern
{
//
// UDP datagram framing of the MediaStream protocol (behavior contract section 8, "Detailed legacy UDP behavior").
// Pure logic: no sockets, no clock, no configuration. The wire layout is identical to the legacy layout in
// ctsMediaStreamProtocol.hpp (host byte order, as legacy):
//   Data datagram:          flag(2) sequence number(8) sender QPC(8) sender QPF(8) payload
//   Connection-ID datagram: flag(2) connection ID(37, NUL included)
//   START message:          the 5 ASCII bytes "START"
// Q22: legacy's client reads the sender QPC and QPF at offsets 8 and 16; this policy uses the offsets the sender
// writes (10 and 18).
//
inline constexpr uint16_t c_udpFramingFlagData = 0x0000;
inline constexpr uint16_t c_udpFramingFlagId = 0x1000;
inline constexpr uint32_t c_udpFramingFlagBytes = 2;
inline constexpr uint32_t c_udpFramingConnectionIdBytes = 37;
inline constexpr uint32_t c_udpFramingConnectionIdDatagramBytes = c_udpFramingFlagBytes + c_udpFramingConnectionIdBytes;
inline constexpr uint32_t c_udpFramingSequenceOffset = c_udpFramingFlagBytes;
inline constexpr uint32_t c_udpFramingQpcOffset = c_udpFramingSequenceOffset + 8;
inline constexpr uint32_t c_udpFramingQpfOffset = c_udpFramingQpcOffset + 8;
inline constexpr uint32_t c_udpFramingDataHeaderBytes = c_udpFramingQpfOffset + 8;
inline constexpr uint32_t c_udpFramingStartBytes = 5;

enum class ctsIoPatternUdpDatagramKind : uint8_t
{
    Invalid,
    Data,
    ConnectionId
};

struct ctsIoPatternUdpDataHeader
{
    int64_t m_sequenceNumber{0};
    int64_t m_qpc{0};
    int64_t m_qpf{0};

    bool operator==(const ctsIoPatternUdpDataHeader&) const noexcept = default;
};

class ctsIoPatternUdpFraming
{
public:
    // The legacy validation: a length below 2, an unknown flag, a Data datagram below 26 bytes or an ID datagram
    // below 39 bytes is Invalid. Longer datagrams are valid (the payload follows the header).
    [[nodiscard]] static ctsIoPatternUdpDatagramKind Classify(std::span<const char> datagram) noexcept
    {
        if (datagram.size() < c_udpFramingFlagBytes)
        {
            return ctsIoPatternUdpDatagramKind::Invalid;
        }

        uint16_t flag{};
        memcpy(&flag, datagram.data(), c_udpFramingFlagBytes);
        if (flag == c_udpFramingFlagData)
        {
            return datagram.size() >= c_udpFramingDataHeaderBytes
                       ? ctsIoPatternUdpDatagramKind::Data
                       : ctsIoPatternUdpDatagramKind::Invalid;
        }
        if (flag == c_udpFramingFlagId)
        {
            return datagram.size() >= c_udpFramingConnectionIdDatagramBytes
                       ? ctsIoPatternUdpDatagramKind::ConnectionId
                       : ctsIoPatternUdpDatagramKind::Invalid;
        }
        return ctsIoPatternUdpDatagramKind::Invalid;
    }

    // buffer must hold at least the 26-byte header; the payload is not touched
    static void EncodeDataHeader(std::span<char> buffer, const ctsIoPatternUdpDataHeader& header) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            buffer.size() < c_udpFramingDataHeaderBytes,
            "ctsIoPatternUdpFraming::EncodeDataHeader needs %u bytes, the buffer has %zu",
            c_udpFramingDataHeaderBytes, buffer.size());

        memcpy(buffer.data(), &c_udpFramingFlagData, c_udpFramingFlagBytes);
        memcpy(buffer.data() + c_udpFramingSequenceOffset, &header.m_sequenceNumber, sizeof(int64_t));
        memcpy(buffer.data() + c_udpFramingQpcOffset, &header.m_qpc, sizeof(int64_t));
        memcpy(buffer.data() + c_udpFramingQpfOffset, &header.m_qpf, sizeof(int64_t));
    }

    [[nodiscard]] static bool TryDecodeDataHeader(std::span<const char> datagram, ctsIoPatternUdpDataHeader& header) noexcept
    {
        if (Classify(datagram) != ctsIoPatternUdpDatagramKind::Data)
        {
            return false;
        }

        memcpy(&header.m_sequenceNumber, datagram.data() + c_udpFramingSequenceOffset, sizeof(int64_t));
        memcpy(&header.m_qpc, datagram.data() + c_udpFramingQpcOffset, sizeof(int64_t));
        memcpy(&header.m_qpf, datagram.data() + c_udpFramingQpfOffset, sizeof(int64_t));
        return true;
    }

    // buffer must be exactly the 39-byte ID datagram (legacy MakeConnectionIdTask fail-fasts otherwise)
    static void EncodeConnectionId(std::span<char> buffer, std::span<const char, c_udpFramingConnectionIdBytes> connectionId) noexcept
    {
        CTS_FAIL_FAST_IF_MSG(
            buffer.size() != c_udpFramingConnectionIdDatagramBytes,
            "ctsIoPatternUdpFraming::EncodeConnectionId needs a %u-byte buffer, the buffer has %zu",
            c_udpFramingConnectionIdDatagramBytes, buffer.size());

        memcpy(buffer.data(), &c_udpFramingFlagId, c_udpFramingFlagBytes);
        memcpy(buffer.data() + c_udpFramingFlagBytes, connectionId.data(), c_udpFramingConnectionIdBytes);
    }

    [[nodiscard]] static bool TryDecodeConnectionId(std::span<const char> datagram, std::span<char, c_udpFramingConnectionIdBytes> connectionId) noexcept
    {
        if (Classify(datagram) != ctsIoPatternUdpDatagramKind::ConnectionId)
        {
            return false;
        }

        memcpy(connectionId.data(), datagram.data() + c_udpFramingFlagBytes, c_udpFramingConnectionIdBytes);
        connectionId[c_udpFramingConnectionIdBytes - 1] = '\0';
        return true;
    }

    // exactly the 5 bytes "START" (legacy ctsMediaStreamMessage::Extract throws for anything else)
    [[nodiscard]] static bool IsStartMessage(std::span<const char> message) noexcept
    {
        return message.size() == c_udpFramingStartBytes && 0 == memcmp(message.data(), "START", c_udpFramingStartBytes);
    }

    // The datagram sizes (header included) of one frame, in send order. Reproduces ctsMediaStreamSendRequests:
    // each datagram is at most maxDatagramBytes, and if the bytes left after a datagram would be 1..26 the datagram is
    // shortened so the next one holds the header plus at least one payload byte. The sizes sum to frameBytes.
    [[nodiscard]] static std::vector<uint32_t> SplitFrame(uint32_t frameBytes, uint32_t maxDatagramBytes)
    {
        CTS_FAIL_FAST_IF_MSG(
            frameBytes <= c_udpFramingDataHeaderBytes,
            "ctsIoPatternUdpFraming::SplitFrame requires a frame larger than the %u-byte header (%u)",
            c_udpFramingDataHeaderBytes, frameBytes);
        CTS_FAIL_FAST_IF_MSG(
            maxDatagramBytes <= c_udpFramingDataHeaderBytes,
            "ctsIoPatternUdpFraming::SplitFrame requires a maximum datagram larger than the %u-byte header (%u)",
            c_udpFramingDataHeaderBytes, maxDatagramBytes);

        std::vector<uint32_t> sizes;
        uint32_t remaining = frameBytes;
        while (remaining > 0)
        {
            uint32_t datagramBytes = remaining > maxDatagramBytes ? maxDatagramBytes : remaining;
            const uint32_t leftover = remaining - datagramBytes;
            if (leftover > 0 && leftover <= c_udpFramingDataHeaderBytes)
            {
                datagramBytes -= c_udpFramingDataHeaderBytes + 1 - leftover;
                CTS_FAIL_FAST_IF_MSG(
                    datagramBytes <= c_udpFramingDataHeaderBytes,
                    "ctsIoPatternUdpFraming::SplitFrame: the maximum datagram (%u) is too small to split a frame of %u bytes",
                    maxDatagramBytes, frameBytes);
            }

            sizes.push_back(datagramBytes);
            remaining -= datagramBytes;
        }
        return sizes;
    }
};
} // namespace ctsTraffic::details::pattern
