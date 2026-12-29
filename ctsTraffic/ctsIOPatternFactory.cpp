/*

Copyright (c) Microsoft Corporation
All rights reserved.

Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.

See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.

*/

// parent header
#include "ctsIOPatternInterface.h"
// cpp headers
#include <memory>
#include <type_traits>
// ctl headers
#include <ctFailfast.hpp>
// project headers
#include "ctsConfig.h"
#include "ctsIOPattern.h"
#include "ctsIOPatternTcp.h"
#include "ctsIOPatternUdpClient.h"
#include "ctsIOPatternUdpServer.h"
#include "ctsIOPatternUdpServices.h"
#include "ctsStatistics.hpp"
// wil headers always included last
#include <wil/stl.h>
#include <wil/network.h>

//
// The engine factory: selects the legacy or the policy-composed engine (-PatternEngine),
// then, for the template engine, one concrete composition per connection from the resolved configuration.
// Only valid combinations are instantiated.
//
namespace ctsTraffic
{
namespace
{
using InterfacePtr = std::shared_ptr<ctsIoPatternInterface>;

enum class RateKind : std::uint8_t
{
    Throttle,
    Burst,
    None
};

struct Selection
{
    bool m_rio;
    bool m_sharedReceive;
    bool m_verify;
    bool m_waitAll;
    bool m_requireAck;
    RateKind m_rate;
    ctsConfig::IoPatternType m_pattern;
};

template <typename Role, typename PatternTag, typename Rate, typename Verification, typename Receive, typename Registration>
InterfacePtr MakeComposition(bool requireAck)
{
    using Buffers = ctsIoPatternBufferPolicy<Receive, Registration>;
    static_assert(
        ctsIoPatternIsValidBufferVerification<Buffers, Verification>,
        "Cannot use a shared buffer across connections and still verify buffers");
    return std::make_shared<ctsIoPatternTcp<ctsTcpStatistics, Role, PatternTag, Buffers, Verification, Rate>>(
        ctsIoPatternAccessSharedBuffers(), requireAck);
}

template <typename Role, typename PatternTag, typename Rate, typename Verification, typename Receive>
InterfacePtr SelectRegistration(const Selection& s)
{
    return s.m_rio
        ? MakeComposition<Role, PatternTag, Rate, Verification, Receive, ctsIoPatternBuffersRio>(s.m_requireAck)
        : MakeComposition<Role, PatternTag, Rate, Verification, Receive, ctsIoPatternBuffersHeap>(s.m_requireAck);
}

template <typename Role, typename PatternTag, typename Rate, typename Verification>
InterfacePtr SelectReceive(const Selection& s)
{
    if (s.m_sharedReceive)
    {
        if constexpr (!std::is_same_v<Verification, ctsIoPatternVerifyNone>)
        {
            // legacy also fails fast on this configuration (ctsIoPattern constructor)
            CTS_FAIL_FAST_MSG("Cannot use a shared buffer across connections and still verify buffers");
        }
        else
        {
            return SelectRegistration<Role, PatternTag, Rate, Verification, ctsIoPatternReceiveShared>(s);
        }
    }
    return SelectRegistration<Role, PatternTag, Rate, Verification, ctsIoPatternReceivePrivate>(s);
}

// verification: none; MsgWaitAll (each receive completes in full or ends the stream, verified at its stamped offset);
// or queued (receives may complete short, so completions are resolved in posting order)
template <typename Role, typename PatternTag, typename Rate>
InterfacePtr SelectVerification(const Selection& s)
{
    if (!s.m_verify)
    {
        return SelectReceive<Role, PatternTag, Rate, ctsIoPatternVerifyNone>(s);
    }
    return s.m_waitAll
        ? SelectReceive<Role, PatternTag, Rate, ctsIoPatternVerifyDataWaitAll>(s)
        : SelectReceive<Role, PatternTag, Rate, ctsIoPatternVerifyData>(s);
}

template <typename Role, typename PatternTag>
InterfacePtr SelectRate(const Selection& s)
{
    switch (s.m_rate)
    {
        case RateKind::Throttle:
            return SelectVerification<Role, PatternTag, ctsIOPatternRateLimitThrottle>(s);
        case RateKind::Burst:
            return SelectVerification<Role, PatternTag, ctsIOPatternRateLimitBurst>(s);
        case RateKind::None:
            break;
    }
    return SelectVerification<Role, PatternTag, ctsIOPatternRateLimitDontThrottle>(s);
}

template <typename Role>
InterfacePtr SelectPattern(const Selection& s)
{
    switch (s.m_pattern)
    {
        case ctsConfig::IoPatternType::Push:
            return SelectRate<Role, ctsIoPatternPatternPush>(s);
        case ctsConfig::IoPatternType::Pull:
            return SelectRate<Role, ctsIoPatternPatternPull>(s);
        case ctsConfig::IoPatternType::PushPull:
            return SelectRate<Role, ctsIoPatternPatternPushPull>(s);
        case ctsConfig::IoPatternType::Duplex:
            return SelectRate<Role, ctsIoPatternPatternDuplex>(s);
        case ctsConfig::IoPatternType::MediaStream:
        case ctsConfig::IoPatternType::NoIoSet:
        default: // NOLINT(clang-diagnostic-covered-switch-default)
            CTS_FAIL_FAST_MSG(
                "-PatternEngine:template does not support IoPattern (%d)",
                static_cast<int>(s.m_pattern));
    }
}

InterfacePtr MakeTemplateMediaStreamPattern(bool listening)
{
    const auto& media = ctsConfig::GetMediaStream();
    auto& services = details::pattern::ctsIoPatternUdpDefaultServices();
    const auto shared = ctsIoPatternAccessSharedBuffers();

    if (listening)
    {
        return std::make_shared<ctsIoPatternUdpServer<details::pattern::ctsIoPatternUdpProductionServices>>(
            services,
            shared,
            media.FramesPerSecond,
            media.FrameSizeBytes,
            ctsConfig::GetTransferSize());
    }

    details::pattern::ctsIoPatternUdpClientSettings settings{};
    settings.m_framesPerSecond = media.FramesPerSecond;
    settings.m_finalFrame = static_cast<int64_t>(media.StreamLengthFrames);
    settings.m_bufferedFrames = static_cast<int64_t>(media.BufferedFrames);
    settings.m_frameSizeBytes = media.FrameSizeBytes;
    settings.m_maxDatagramBytes = media.DatagramMaxSize;
    settings.m_receivesToPost = ctsConfig::g_configSettings->PrePostRecvs;

    return std::make_shared<ctsIoPatternUdpClient<details::pattern::ctsIoPatternUdpProductionServices>>(
        services,
        shared,
        settings,
        ctsConfig::g_configSettings->ShouldVerifyBuffers);
}

InterfacePtr MakeTemplatePattern(bool requireAck)
{
    const bool listening = ctsConfig::IsListening();
    if (ctsConfig::IoPatternType::MediaStream == ctsConfig::g_configSettings->IoPattern)
    {
        return MakeTemplateMediaStreamPattern(listening);
    }

    Selection selection{};
    selection.m_requireAck = !listening || requireAck;
    selection.m_rio = WI_IsFlagSet(ctsConfig::g_configSettings->SocketFlags, WSA_FLAG_REGISTERED_IO);
    selection.m_sharedReceive = ctsConfig::g_configSettings->UseSharedBuffer;
    selection.m_verify = ctsConfig::g_configSettings->ShouldVerifyBuffers;
    // the config rejects -MsgWaitAll with the ReadWrite IO function (-PatternEngine:template), so the flag is
    // only set when the executor can honor it
    selection.m_waitAll = (ctsConfig::g_configSettings->Options & ctsConfig::OptionType::MsgWaitAll) != 0;
    selection.m_pattern = ctsConfig::g_configSettings->IoPattern;
    // Throttle when a rate limit is set, otherwise Burst when a burst count is set, otherwise no pacing
    if (ctsConfig::IsTcpRateLimited())
    {
        selection.m_rate = RateKind::Throttle;
    }
    else if (ctsConfig::g_configSettings->BurstCount.has_value())
    {
        selection.m_rate = RateKind::Burst;
    }
    else
    {
        selection.m_rate = RateKind::None;
    }

    return listening
        ? SelectPattern<ctsIoPatternProtocolTcpServer>(selection)
        : SelectPattern<ctsIoPatternProtocolTcpClient>(selection);
}
} // namespace

std::shared_ptr<ctsIoPatternInterface> ctsIoPatternInterface::MakeIoPattern(bool requireAck)
{
    if (ctsConfig::PatternEngineType::Template == ctsConfig::g_configSettings->PatternEngine)
    {
        return MakeTemplatePattern(requireAck);
    }

    return ctsIoPattern::MakeIoPattern();
}
} // namespace ctsTraffic
