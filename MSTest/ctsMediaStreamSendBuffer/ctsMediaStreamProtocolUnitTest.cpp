/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#include <sdkddkver.h>
#include "CppUnitTest.h"

#include <string>
#include <vector>
#include <ctString.hpp>
#include "ctsMediaStreamProtocol.hpp"

#include <wil/resource.h>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;
using namespace ctsTraffic;
using namespace ctsTraffic::pattern;

constexpr uint32_t c_maxDatagramBytes = 1400;
static uint32_t g_datagramMaxSize = c_maxDatagramBytes;

const ctsConfig::MediaStreamSettings& ctsConfig::GetMediaStream() noexcept
{
    static MediaStreamSettings returnSettings{};
    returnSettings.DatagramMaxSize = g_datagramMaxSize;
    return returnSettings;
}

namespace ctsUnitTest
{
TEST_CLASS(ctsMediaStreamProtocolUnitTest)
{
    static constexpr int64_t SequenceNumber = 1LL;
    char* BufferPtr = nullptr;

public:
    TEST_METHOD(IteratorSingleBufferValidationTest)
    {
        ctsMediaStreamSendRequests testbuffer(c_udpFramingDataHeaderBytes + 1, SequenceNumber, BufferPtr);

        Assert::IsFalse(
            testbuffer.begin() == testbuffer.end(),
            L"begin(iterator) cannot equal end(iterator)");

        auto starting = std::begin(testbuffer);
        const auto ending = std::end(testbuffer);
        while (starting != ending)
        {
            // verify operator->
            Assert::AreEqual(static_cast<size_t>(5), starting->size());
            // verify operator*
            const auto& deref = *starting;
            Assert::AreEqual(static_cast<size_t>(5), deref.size());
            ++starting;
        }
    }

    TEST_METHOD(IteratorMultipleBufferValidationTest)
    {
        ctsMediaStreamSendRequests testbuffer(c_maxDatagramBytes + 1, SequenceNumber, BufferPtr);
        Assert::IsFalse(
            testbuffer.begin() == testbuffer.end(),
            L"begin(iterator) cannot equal end(iterator)");

        auto starting = std::begin(testbuffer);
        const auto ending = std::end(testbuffer);
        while (starting != ending)
        {
            // verify operator->
            Assert::AreEqual(static_cast<size_t>(5), starting->size());
            // verify operator*
            const auto& deref = *starting;
            Assert::AreEqual(static_cast<size_t>(5), deref.size());
            ++starting;
        }
    }

    TEST_METHOD(TinySendRequest)
    {
        static constexpr uint32_t buffer_size = c_udpFramingDataHeaderBytes + 1;

        ctsMediaStreamSendRequests testbuffer(buffer_size, SequenceNumber, BufferPtr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 1;
        Assert::AreEqual(expected_datagram_count, dgrams_returned);
    }

    TEST_METHOD(OneDatagramSendRequest)
    {
        static constexpr uint32_t buffer_size = c_maxDatagramBytes;

        ctsMediaStreamSendRequests testbuffer(buffer_size, SequenceNumber, BufferPtr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 1;
        Assert::AreEqual(expected_datagram_count, dgrams_returned);
    }

    TEST_METHOD(OneDatagramMinusOneSendRequest)
    {
        static constexpr uint32_t buffer_size = c_maxDatagramBytes - 1;

        ctsMediaStreamSendRequests testbuffer(buffer_size, 1, nullptr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 1;
        Assert::AreEqual(expected_datagram_count, dgrams_returned);
    }

    TEST_METHOD(OneDatagramPlusOneSendRequest)
    {
        static constexpr uint32_t buffer_size = c_maxDatagramBytes + 1;

        ctsMediaStreamSendRequests testbuffer(buffer_size, SequenceNumber, BufferPtr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 2;
        Assert::AreEqual(expected_datagram_count, dgrams_returned);

        // the first datagram shrinks so the last one holds the header plus at least one payload byte
        std::vector<uint32_t> sizes;
        for (const auto& buffer_array : testbuffer)
        {
            uint32_t datagram_bytes = 0;
            for (const auto& wsa_buf : buffer_array)
            {
                datagram_bytes += wsa_buf.len;
            }
            sizes.push_back(datagram_bytes);
        }
        Assert::IsTrue(sizes == std::vector<uint32_t>{c_maxDatagramBytes - c_udpFramingDataHeaderBytes, c_udpFramingDataHeaderBytes + 1});
    }

    TEST_METHOD(SmallestDatagramSizeSplitsAFrameWithoutUnderflow)
    {
        g_datagramMaxSize = c_udpFramingMinDatagramMaxBytes;
        const auto restore = wil::scope_exit([]() noexcept { g_datagramMaxSize = c_maxDatagramBytes; });

        // one byte over a datagram forces the largest reduction: the first datagram is left with no payload
        ctsMediaStreamSendRequests testbuffer(c_udpFramingMinDatagramMaxBytes + 1, SequenceNumber, BufferPtr);
        std::vector<uint32_t> payloads;
        for (const auto& buffer_array : testbuffer)
        {
            payloads.push_back(buffer_array[4].len);
        }
        Assert::IsTrue(payloads == std::vector<uint32_t>{0, 1});
    }

    TEST_METHOD(ExactlyTwoDatagramSendRequest)
    {
        static constexpr uint32_t buffer_size = 2 * c_maxDatagramBytes;

        ctsMediaStreamSendRequests testbuffer(buffer_size, SequenceNumber, BufferPtr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 2;
        Assert::AreEqual(expected_datagram_count, dgrams_returned);
    }

    TEST_METHOD(LargeSendRequest)
    {
        static constexpr uint32_t buffer_size = 123456789;

        ctsMediaStreamSendRequests testbuffer(buffer_size, SequenceNumber, BufferPtr);
        this->verify_protocol_header(testbuffer);
        const auto dgrams_returned = this->verify_byte_count(testbuffer, buffer_size);

        static constexpr uint32_t expected_datagram_count = 88184; // 123456789 / 1400 (+ 1)
        Assert::AreEqual(expected_datagram_count, dgrams_returned);
    }

    TEST_METHOD(StartTaskCarriesTheStartMessage)
    {
        const ctsTask task = ctsIoPatternUdpFraming::MakeStartTask();
        Assert::IsTrue(task.m_ioAction == ctsTaskAction::Send);
        Assert::IsFalse(task.m_trackIo);
        Assert::AreEqual(5u, task.m_bufferLength);
        Assert::AreEqual(0, memcmp(task.m_buffer, "START", 5));

        // accepted: throwing fails the test
        ctsIoPatternUdpFraming::ParseStartMessage(task.m_buffer, task.m_bufferLength);
    }

    TEST_METHOD(ParseStartMessageRejectsAnythingElse)
    {
        Assert::ExpectException<wil::ResultException>([] { ctsIoPatternUdpFraming::ParseStartMessage("START", 4); });
        Assert::ExpectException<wil::ResultException>([] { ctsIoPatternUdpFraming::ParseStartMessage("start", 5); });
        Assert::ExpectException<wil::ResultException>([] { ctsIoPatternUdpFraming::ParseStartMessage("STARTS", 6); });
    }

private:
    void verify_protocol_header(ctsMediaStreamSendRequests& _testbuffer) const
    {
        for (auto& buffer_array : _testbuffer)
        {
            Assert::AreEqual(static_cast<ULONG>(c_udpFramingFlagBytes), buffer_array[0].len);
            Assert::AreEqual(c_udpFramingFlagData, *reinterpret_cast<unsigned short*>(buffer_array[0].buf));
        }
    }

    uint32_t verify_byte_count(ctsMediaStreamSendRequests& _testbuffer, uint32_t _buffer_size) const
    {
        Logger::WriteMessage(
            wil::str_printf<std::wstring>(L"Buffer size %u\n", _buffer_size).c_str());

        uint32_t datagram_count = 0;
        uint32_t total_bytes = 0;
        for (auto& buffer_array : _testbuffer)
        {
            for (const auto& wsa_buf : buffer_array)
            {
                Logger::WriteMessage(
                    wil::str_printf<std::wstring>(L"Buffer length %u  :  ", wsa_buf.len).c_str());
                total_bytes += wsa_buf.len;
            }
            Logger::WriteMessage(L"\n");
            ++datagram_count;
        }

        Assert::AreEqual(_buffer_size, total_bytes);

        return datagram_count;
    }
};
}
