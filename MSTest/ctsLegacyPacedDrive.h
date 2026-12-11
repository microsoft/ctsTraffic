/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

#pragma once

// Shared by the legacy ctsIoPattern test projects (include after CppUnitTest.h and ctsIOPattern.h).
//
// P1 paced-send gate: once InitiateIo has returned a Send with m_timeOffsetMilliseconds > 0, it must return no
// further Send until that delayed Send has been returned through CompleteIo; Recvs may still be returned.

#include <algorithm>
#include <cstring>
#include <deque>

namespace ctsUnitTest::paced
{
// restores the pacing settings a test changes, so later tests in the class keep their defaults
struct PacingConfigRestore
{
    PacingConfigRestore() = default;
    PacingConfigRestore(const PacingConfigRestore&) = delete;
    PacingConfigRestore& operator=(const PacingConfigRestore&) = delete;
    PacingConfigRestore(PacingConfigRestore&&) = delete;
    PacingConfigRestore& operator=(PacingConfigRestore&&) = delete;

    ~PacingConfigRestore() noexcept
    {
        ctsTraffic::ctsConfig::g_configSettings->TcpBytesPerSecondPeriod = 100LL;
        ctsTraffic::ctsConfig::g_configSettings->BurstCount = std::nullopt;
        ctsTraffic::ctsConfig::g_configSettings->BurstDelay = std::nullopt;
    }
};

struct PacedDrive
{
    std::deque<ctsTraffic::ctsTask> m_inFlight;
    uint64_t m_payloadBytesSent = 0;
    uint64_t m_payloadBytesRecv = 0;
    uint32_t m_delayedSends = 0;
    uint32_t m_recvsWhileDelayed = 0;
    bool m_shutdownCompleted = false;
    ctsTraffic::ctsIoStatus m_status = ctsTraffic::ctsIoStatus::ContinueIo;

    [[nodiscard]] bool DelayedSendInFlight() const
    {
        return std::any_of(m_inFlight.begin(), m_inFlight.end(), [](const ctsTraffic::ctsTask& task) {
            return ctsTraffic::ctsTaskAction::Send == task.m_ioAction && task.m_timeOffsetMilliseconds > 0;
        });
    }
};

// one InitiateIo, asserting the gate; queues and returns the task (None is not queued)
inline ctsTraffic::ctsTask Post(ctsTraffic::ctsIoPattern& pattern, PacedDrive& drive)
{
    using namespace ctsTraffic;
    using Microsoft::VisualStudio::CppUnitTestFramework::Assert;

    const bool gated = drive.DelayedSendInFlight();
    const ctsTask task = pattern.InitiateIo();
    if (gated)
    {
        Assert::IsFalse(ctsTaskAction::Send == task.m_ioAction, L"InitiateIo returned a Send while a delayed Send was in flight");
        if (ctsTaskAction::Recv == task.m_ioAction)
        {
            ++drive.m_recvsWhileDelayed;
        }
    }
    if (ctsTaskAction::None != task.m_ioAction)
    {
        if (ctsTaskAction::Send == task.m_ioAction && task.m_timeOffsetMilliseconds > 0)
        {
            ++drive.m_delayedSends;
        }
        drive.m_inFlight.push_back(task);
    }
    return task;
}

// completes one in-flight task as a well-behaved peer and executor would: payload IO in full (received payload carries
// the expected pattern bytes), control IO with its length, shutdown and the FIN Recv with 0 bytes
inline ctsTraffic::ctsIoStatus Complete(ctsTraffic::ctsIoPattern& pattern, PacedDrive& drive, const ctsTraffic::ctsTask& task)
{
    using namespace ctsTraffic;

    const auto found = std::find_if(drive.m_inFlight.begin(), drive.m_inFlight.end(), [&](const ctsTask& entry) {
        return entry.m_ioAction == task.m_ioAction && entry.m_buffer == task.m_buffer && entry.m_bufferOffset == task.m_bufferOffset &&
               entry.m_expectedPatternOffset == task.m_expectedPatternOffset && entry.m_bufferLength == task.m_bufferLength &&
               entry.m_timeOffsetMilliseconds == task.m_timeOffsetMilliseconds;
    });
    Microsoft::VisualStudio::CppUnitTestFramework::Assert::IsTrue(found != drive.m_inFlight.end(), L"fixture: completing a task that is not in flight");
    drive.m_inFlight.erase(found);

    uint32_t bytes = 0;
    const bool control = ctsTask::BufferType::TcpConnectionId == task.m_bufferType || ctsTask::BufferType::CompletionMessage == task.m_bufferType;
    if (ctsTaskAction::Send == task.m_ioAction)
    {
        bytes = task.m_bufferLength;
        if (!control)
        {
            drive.m_payloadBytesSent += bytes;
        }
    }
    else if (ctsTaskAction::Recv == task.m_ioAction)
    {
        if (control || task.m_trackIo)
        {
            bytes = task.m_bufferLength;
        }
        if (task.m_trackIo)
        {
            memcpy(task.m_buffer + task.m_bufferOffset, ctsIoPattern::AccessSharedBuffer() + task.m_expectedPatternOffset, bytes);
            drive.m_payloadBytesRecv += bytes;
        }
    }
    else if (ctsTaskAction::GracefulShutdown == task.m_ioAction)
    {
        drive.m_shutdownCompleted = true;
    }

    drive.m_status = pattern.CompleteIo(task, bytes, NO_ERROR);
    return drive.m_status;
}

// posts until None, then completes the oldest undelayed task (a delayed Send completes only when nothing else is in
// flight, as its timer fires last); repeats to the end of the transfer
inline void DriveToEnd(ctsTraffic::ctsIoPattern& pattern, PacedDrive& drive)
{
    using namespace ctsTraffic;
    using Microsoft::VisualStudio::CppUnitTestFramework::Assert;

    for (uint32_t iteration = 0; iteration < 10'000; ++iteration)
    {
        if (ctsIoStatus::ContinueIo == drive.m_status)
        {
            while (ctsTaskAction::None != Post(pattern, drive).m_ioAction)
            {
            }
        }

        if (drive.m_inFlight.empty())
        {
            Assert::IsTrue(ctsIoStatus::CompletedIo == drive.m_status, L"no IO in flight only at the end");
            return;
        }

        auto next = std::find_if(drive.m_inFlight.begin(), drive.m_inFlight.end(), [](const ctsTask& task) {
            return task.m_timeOffsetMilliseconds == 0;
        });
        if (next == drive.m_inFlight.end())
        {
            next = drive.m_inFlight.begin();
        }
        const ctsTask task = *next;
        Complete(pattern, drive, task);
    }
    Assert::Fail(L"the transfer did not finish");
}
}
