/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// ReSharper disable CppInconsistentNaming
#pragma once

// cpp headers
#include <array>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <span>
#include <string>
// os headers
#include <Windows.h>
// ctl headers
#include <ctFailfast.hpp>
#include <ctTimer.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOTask.hpp"
#include "ctsStatistics.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>
#include <wil/resource.h>

namespace ctsTraffic::pattern
{
//
// UDP datagram framing of the MediaStream protocol (behavior contract section 8), host byte order:
//   Data datagram:          flag(2) sequence number(8) sender QPC(8) sender QPF(8) payload
//   Connection-ID datagram: flag(2) connection ID(37, NUL included)
//   START message:          the 5 ASCII bytes "START"
// Q22: the sender QPC and QPF are read at the offsets the sender writes (10 and 18).
//
inline constexpr uint16_t c_udpFramingFlagData = 0x0000;
inline constexpr uint16_t c_udpFramingFlagId = 0x1000;
inline constexpr uint32_t c_udpFramingFlagBytes = 2;
inline constexpr uint32_t c_udpFramingConnectionIdBytes = ctsStatistics::ConnectionIdLength;
inline constexpr uint32_t c_udpFramingConnectionIdDatagramBytes = c_udpFramingFlagBytes + c_udpFramingConnectionIdBytes;
inline constexpr uint32_t c_udpFramingSequenceOffset = c_udpFramingFlagBytes;
inline constexpr uint32_t c_udpFramingQpcOffset = c_udpFramingSequenceOffset + 8;
inline constexpr uint32_t c_udpFramingQpfOffset = c_udpFramingQpcOffset + 8;
inline constexpr uint32_t c_udpFramingDataHeaderBytes = c_udpFramingQpfOffset + 8;
// below two headers, splitting a frame can underflow the payload length of a datagram
inline constexpr uint32_t c_udpFramingMinDatagramMaxBytes = 2 * c_udpFramingDataHeaderBytes;
inline constexpr char c_udpFramingStartString[] = "START";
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
    // A length below 2, an unknown flag, a Data datagram below 26 bytes or an ID datagram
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

    // buffer must be exactly the 39-byte ID datagram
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

    // the Send task carrying the client's START message
    [[nodiscard]] static ctsTask MakeStartTask() noexcept
    {
        ctsTask task;
        task.m_ioAction = ctsTaskAction::Send;
        task.m_bufferType = ctsTask::BufferType::Static;
        task.SetSendBuffer(c_udpFramingStartString);
        task.m_bufferLength = c_udpFramingStartBytes;
        task.m_trackIo = false;
        return task;
    }

    // throws unless the message is exactly the 5 bytes "START"
    static void ParseStartMessage(_In_reads_bytes_(inputLength) const char* inputBuffer, uint32_t inputLength)
    {
        if (inputLength == c_udpFramingStartBytes &&
            memcmp(inputBuffer, c_udpFramingStartString, c_udpFramingStartBytes) == 0)
        {
            return;
        }

        THROW_HR_MSG(HRESULT_FROM_WIN32(ERROR_INVALID_DATA),
            "Invalid MediaStream message: %hs",
            std::string(inputBuffer, inputLength).c_str());
    }
};
} // namespace ctsTraffic::pattern

namespace ctsTraffic
{
class ctsMediaStreamSendRequests
{
public:
    ~ctsMediaStreamSendRequests() = default;
    ctsMediaStreamSendRequests() = delete;
    ctsMediaStreamSendRequests(const ctsMediaStreamSendRequests&) = delete;
    ctsMediaStreamSendRequests& operator=(const ctsMediaStreamSendRequests&) = delete;
    ctsMediaStreamSendRequests(ctsMediaStreamSendRequests&&) = delete;
    ctsMediaStreamSendRequests& operator=(ctsMediaStreamSendRequests&&) = delete;


    static constexpr uint32_t c_bufferArraySize = 5;
    //
    // compose iteration across buffers to be sent per instantiated request
    //
    class iterator
    {
    public:
        // iterator_traits
        // - allows <algorithm> functions to be used
        using iterator_category = std::forward_iterator_tag;
        using value_type = std::array<WSABUF, c_bufferArraySize>;
        using difference_type = size_t;
        using pointer = std::array<WSABUF, c_bufferArraySize>*;
        using reference = std::array<WSABUF, c_bufferArraySize>&;

        ~iterator() = default;
        iterator(const iterator&) = default;
        iterator& operator=(const iterator&) = default;
        iterator(iterator&&) = default;
        iterator& operator=(iterator&&) = default;

        // Dereferencing operators
        // - returning non-const array references as Winsock APIs don't take const WSABUF*
        std::array<WSABUF, c_bufferArraySize>* operator->() noexcept
        {
            CTS_FAIL_FAST_IF_MSG(
                nullptr == m_qpcAddress,
                "Invalid ctsMediaStreamSendRequests::iterator being dereferenced (%p)", this);

            // refresh the QPC value at the last possible moment before returning the array to the user
            _Analysis_assume_(m_qpcAddress != nullptr);
            QueryPerformanceCounter(m_qpcAddress);
            return &m_wsaBufArray;
        }

        std::array<WSABUF, c_bufferArraySize>& operator*() noexcept
        {
            CTS_FAIL_FAST_IF_MSG(
                nullptr == m_qpcAddress,
                "Invalid ctsMediaStreamSendRequests::iterator being dereferenced (%p)", this);

            // refresh the QPC value at the last possible moment before returning the array to the user
            _Analysis_assume_(m_qpcAddress != nullptr);
            QueryPerformanceCounter(m_qpcAddress);
            return m_wsaBufArray;
        }

        bool operator ==(const iterator& comparand) const noexcept
        {
            return m_qpcAddress == comparand.m_qpcAddress &&
                   m_bytesToSend == comparand.m_bytesToSend;
        }

        bool operator !=(const iterator& comparand) const noexcept
        {
            return !(*this == comparand);
        }

        iterator& operator++() noexcept
        {
            CTS_FAIL_FAST_IF_MSG(
                nullptr == m_qpcAddress,
                "Invalid ctsMediaStreamSendRequests::iterator being dereferenced (%p)", this);

            // if bytes is zero, then increment to the end() iterator
            if (0 == m_bytesToSend)
            {
                m_qpcAddress = nullptr;
            }
            else
            {
                m_bytesToSend -= this->UpdateBufferLength();
            }

            return *this;
        }

        iterator operator++(int) noexcept
        {
            const iterator temp(*this);
            ++*this;
            return temp;
        }

    private:
        // constructor is only available to the begin() and end() methods of ctsMediaStreamSendRequests
        friend class ctsMediaStreamSendRequests;

        iterator(_In_opt_ LARGE_INTEGER* qpcAddress, int64_t bytesToSend, uint32_t maxDatagramSize, const std::array<WSABUF, c_bufferArraySize>& wsaBufferArray) noexcept :
            m_qpcAddress(qpcAddress),
            m_bytesToSend(bytesToSend),
            m_maxDatagramSize(maxDatagramSize),
            m_wsaBufArray(wsaBufferArray)
        {
            // set the buffer length for the first iterator
            m_bytesToSend -= this->UpdateBufferLength();
        }

        uint32_t UpdateBufferLength() noexcept
        {
            // only update when not the end() iterator
            if (m_qpcAddress)
            {
                if (m_bytesToSend > m_maxDatagramSize)
                {
                    m_wsaBufArray[4].len = m_maxDatagramSize - pattern::c_udpFramingDataHeaderBytes;
                }
                else
                {
                    m_wsaBufArray[4].len = static_cast<uint32_t>(m_bytesToSend - pattern::c_udpFramingDataHeaderBytes);
                }

                auto totalBytesToSend =
                    m_wsaBufArray[0].len + m_wsaBufArray[1].len + m_wsaBufArray[2].len + m_wsaBufArray[3].len + m_wsaBufArray[4].len;

                // must guarantee that after we send this datagram we have enough bytes for the next send if there are bytes left over
                const auto bytesRemaining = m_bytesToSend - static_cast<int64_t>(totalBytesToSend);
                if (bytesRemaining > 0 && bytesRemaining <= pattern::c_udpFramingDataHeaderBytes)
                {
                    // subtract out enough bytes so the next datagram will be large enough for the header and at least one byte of data
                    auto newLength = m_wsaBufArray[4].len;
                    const auto deltaToRemove = pattern::c_udpFramingDataHeaderBytes + 1 - static_cast<uint32_t>(bytesRemaining);
                    newLength -= deltaToRemove;

                    m_wsaBufArray[4].len = newLength;
                    totalBytesToSend -= deltaToRemove;
                }

                return totalBytesToSend;
            }

            return 0UL;
        }

        LARGE_INTEGER* m_qpcAddress;
        int64_t m_bytesToSend;
        uint32_t m_maxDatagramSize;
        std::array<WSABUF, c_bufferArraySize> m_wsaBufArray;
    };


    //
    // Constructor of the ctsMediaStreamSendRequests captures the properties of the next Send() request
    // - the total # of bytes to send (across X number of send requests)
    // - the sequence number to tag in every send request
    //
    ctsMediaStreamSendRequests(int64_t bytesToSend, int64_t sequenceNumber, const char* sendBuffer) noexcept :
        m_qpf(ctl::ctTimer::snap_qpf()),
        m_bytesToSend(bytesToSend),
        m_sequenceNumber(sequenceNumber),
        m_maxDatagramSize(ctsConfig::GetMediaStream().DatagramMaxSize)
    {
        CTS_FAIL_FAST_IF_MSG(
            bytesToSend <= pattern::c_udpFramingDataHeaderBytes,
            "ctsMediaStreamSendRequests requires a buffer size to send larger than the ctsTraffic UDP header");

        // buffer layout: header#, seq. number, qpc, qpf, then the buffered data
        m_wsaBuffer[0].buf = reinterpret_cast<char*>(const_cast<uint16_t*>(&pattern::c_udpFramingFlagData));
        m_wsaBuffer[0].len = pattern::c_udpFramingFlagBytes;

        m_wsaBuffer[1].buf = reinterpret_cast<char*>(&m_sequenceNumber);
        m_wsaBuffer[1].len = sizeof(m_sequenceNumber);

        m_wsaBuffer[2].buf = reinterpret_cast<char*>(&m_qpcValue.QuadPart);
        m_wsaBuffer[2].len = sizeof(m_qpcValue.QuadPart);

        m_wsaBuffer[3].buf = reinterpret_cast<char*>(&m_qpf);
        m_wsaBuffer[3].len = sizeof(m_qpf);

        m_wsaBuffer[4].buf = const_cast<char*>(sendBuffer);
        // the "this->wsabuf[4].len" field is dependent on bytes_to_send and can change by iterator()
    }

    [[nodiscard]] iterator begin() noexcept
    {
        return {&m_qpcValue, m_bytesToSend, m_maxDatagramSize, m_wsaBuffer};
    }

    [[nodiscard]] iterator end() const noexcept
    {
        // end == null qpc + 0 byte length
        return {nullptr, 0, 0, m_wsaBuffer};
    }


private:
    std::array<WSABUF, c_bufferArraySize> m_wsaBuffer{};
    LARGE_INTEGER m_qpcValue{};
    int64_t m_qpf;
    int64_t m_bytesToSend;
    int64_t m_sequenceNumber;
    uint32_t m_maxDatagramSize{};
};
}
