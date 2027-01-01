# Legacy I/O test removal inventory

The legacy engine and its private state were removed. These tests no longer apply to the topic binary. The shipped `Releases\2.0.4.0` binary remains available for historical comparison. Template policy, composed-engine, configuration, executor and socket tests remain; renamed mixed tests are not listed as deleted. The separate OW-19 and OW-47 implementations were not part of this change.

## ctsIOPatternUnitTest_Client

Legacy-only engine/state tests; the implementation and its private state were removed. Applicable template behavior remains in policy and composed-engine tests.

- `TestBaseClass_SuccessfulSend`
- `Push_Client_NoneWhileTheOnlySendIsPendedThenNextSendAfterCompletion`
- `TestBaseClass_SuccessfulMultipleSends`
- `TestBaseClass_SuccessfulSend_HardShutdown`
- `TestBaseClass_ReceivedNoBytesWithServerStatus`
- `Push_Client_CompletionDoneSplitRecv_ShortFirstPieceFailsWithoutReassembly`
- `TestBaseClass_FailedReceivingServerStatus`
- `TestBaseClass_FailSend`
- `TestBaseClass_FailMultipleSends`
- `TestBaseClass_FailReceivingConnectionId`
- `TestBaseClass_FailGracefulShutdownAfterSend`
- `TestBaseClass_FailHardShutdownAfterSend`
- `TestBaseClass_FailGracefulShutdownAFterRecv`
- `TestBaseClass_FailHardShutdownAFterRecv`
- `TestBaseClass_FailFINAfterSend`
- `TestClientBaseClass_FailFINAfterRecv`
- `TestClientBaseClass_TooManyBytesOnFINAfterSend`
- `TestClientBaseClass_TooManyBytesOnFINAfterRecv`
- `PushClient_NotVerifyingBuffersNotUsingSharedBuffer_Graceful`
- `PushClient_NotVerifyingBuffersNotUsingSharedBuffer_Rude`
- `PushClient_VerifyingBuffersNotUsingSharedBuffer_Graceful`
- `PushClient_VerifyingBuffersNotUsingSharedBuffer_Rude`
- `PushClient_NotVerifyingBuffersUsingSharedBuffer_Graceful`
- `PushClient_NotVerifyingBuffersUsingSharedBuffer_Rude`
- `PushClient_MultipleSendsWithISBEnabled`
- `PushClient_MultipleSendsWithISBEnabledInterleaving`
- `PushClient_LargeNumberOfSendsWithISBEnabled`
- `PushClient_OneSendInFlightWithISBEnabledWhenISBIsSmallerThanBufferSize`
- `PushClient_MultipleSendsWithISBEnabledOffsetFromBufferSize`
- `PullClient_NotVerifyingBuffersNotUsingSharedBuffer_Graceful`
- `PullClient_NotVerifyingBuffersNotUsingSharedBuffer_Rude`
- `PullClient_NotVerifyingBuffersNotUsingSharedBuffer_SmallRecvs_Graceful`
- `PullClient_NotVerifyingBuffersNotUsingSharedBuffer_SmallRecvs_Rude`
- `PullClient_VerifyingBuffersNotUsingSharedBuffer_Graceful`
- `PullClient_VerifyingBuffersNotUsingSharedBuffer_Rude`
- `PullClient_VerifyingBuffersNotUsingSharedBuffer_SmallRecvs_Graceful`
- `PullClient_VerifyingBuffersNotUsingSharedBuffer_SmallRecvs_Rude`
- `PullClient_NotVerifyingBuffersUsingSharedBuffer_Graceful`
- `PullClient_NotVerifyingBuffersUsingSharedBuffer_Rude`
- `P1_RateLimitedPushClientHoldsSendsBehindADelayedSend`
- `P1_BurstPushClientHoldsSendsBehindADelayedSend`

## ctsIOPatternUnitTest_Server

Legacy-only engine/state tests; the implementation and its private state were removed. Applicable template behavior remains in policy and composed-engine tests.

- `TestBaseClass_SingleSuccessfulRecv_Server`
- `TestBaseClass_FailSendingConnectionId`
- `TestBaseClass_FailRecv`
- `TestServerBaseClass_FailFINAfterRecv`
- `TestServerBaseClass_TooManyBytesOnFINAfterSend`
- `TestServerBaseClass_TooManyBytesOnFINAfterRecv`
- `TestBaseClass_InvalidBytesOnRecv`
- `PushServer_NotVerifyingBuffersNotUsingSharedBuffer`
- `PushServer_NotVerifyingBuffersNotUsingSharedBuffer_SmallRecvs`
- `PushServer_VerifyingBuffersNotUsingSharedBuffer`
- `PushServer_VerifyingBuffersNotUsingSharedBuffer_SmallRecvs`
- `PushServer_NotVerifyingBuffersUsingSharedBuffer`
- `PullServer_NotVerifyingBuffersNotUsingSharedBuffer`
- `PullServer_VerifyingBuffersNotUsingSharedBuffer`
- `PullServer_NotVerifyingBuffersUsingSharedBuffer`

## ctsIOPatternUnitTest_Duplex

Legacy-only engine/state tests; the implementation and its private state were removed. Applicable template behavior remains in policy and composed-engine tests.

- `Duplex_Client_Graceful_RecvThenSend`
- `Duplex_Client_Graceful_SendThenRecv`
- `Duplex_OddTotalIsRoundedUpAndSplitEvenly_BothRoles`
- `Duplex_Client_HardShutdown`
- `Duplex_Server_Graceful_SendThenRecv`
- `Duplex_Server_Graceful_RecvThenSend`
- `Duplex_Client_PartialRecv_RepostsRemainder`
- `Duplex_Server_TolerateRstWhileAwaitingFin`
- `Duplex_Client_FailConnectionId`
- `Duplex_Server_FailConnectionId`
- `Duplex_Client_FailDataSend`
- `Duplex_Client_FailDataRecv`
- `Duplex_Client_PrematureFinDuringTransfer`
- `Duplex_Client_ExtraBytesWhenExpectingFin`
- `Duplex_Client_FailReceivingServerCompletion`
- `Duplex_Client_FailGracefulShutdown`
- `Duplex_Client_FailFinWithRst`
- `Duplex_Client_SendLast_SendFails`
- `Duplex_Client_SendLast_SendRst`
- `Duplex_Server_SendLast_SendFails`
- `Duplex_Client_RecvLast_RecvFails`
- `Duplex_Client_RecvLast_RecvRst`
- `Duplex_Client_RecvLast_PartialThenComplete`
- `Duplex_Server_RecvLast_RecvFails`
- `Duplex_Client_HardShutdown_SendLast`
- `Duplex_Client_HardShutdown_Fails`
- `Duplex_Client_CompletionTooFewBytes`
- `Duplex_Client_CompletionWrongContent`
- `Duplex_Client_FailFinWithConnAborted`
- `Duplex_Client_FailFinWithTimeout`
- `Duplex_Client_CleanFin_RecvLast`
- `Duplex_Server_TolerateTimeoutAwaitingFin`
- `Duplex_Server_TolerateConnAbortedAwaitingFin`
- `Duplex_Server_FailFinWithError`
- `Duplex_Server_ExtraBytesWhenExpectingFin`
- `Duplex_Server_FailSendingCompletion`
- `Duplex_Client_CompletionDoneSplitRecv_ShortFirstPieceFailsWithoutReassembly`
- `Duplex_Client_CompletionDoneSplitRecv_OneByteFails`
- `Duplex_Client_CompletionDoneSplitRecv_ThreeBytesFails`
- `Duplex_Server_CompletionDoneSplitSend_ShortSendAdvancesWithoutResend`
- `Duplex_Server_CompletionDoneSplitSend_OneByteAdvances`
- `Duplex_Client_DataRecvCappedBelowSocketBuffer_DoneCannotCoalesce`
- `Duplex_Client_PartialFinalData_ThenDone_Deframed`
- `Duplex_Server_DataRecvCapped_FinCannotCoalesce`
- `Duplex_Client_MultipleConcurrentSends_PendedThenNone`
- `Duplex_Client_MultipleConcurrentSends_CompleteReverseOrder`
- `Duplex_Client_MultipleConcurrentSends_ReDriveAfterCompletion`
- `Duplex_Client_IsbMode_DynamicBacklogGatesSends`
- `Duplex_Server_MultipleConcurrentSends_CompleteInOrder`
- `Duplex_Server_MultipleConcurrentSends_CompleteReverseOrder`
- `P1_RateLimitedDuplexClientKeepsReceivingBehindADelayedSend`

## ctsIOPatternStateUnitTest

Legacy-only engine/state tests; the implementation and its private state were removed. Applicable template behavior remains in policy and composed-engine tests.

- `TestGetMaxTransfer`
- `TestGetRemainingTransfer`
- `TestSetMaxTransfer`
- `TestGetRemainingTransferAfterSetMaxTransfer`
- `TestClientIsCompletedNoIo`
- `TestServerIsCompletedNoIo`
- `TestSuccessfullySendConnectionId`
- `TestFailedSendConnectionId`
- `TestSuccessfullyReceiveConnectionId`
- `TestFailedReceiveConnectionId`
- `TestReceivedTooFewBytesForConnectionId`
- `TestClientFailIo`
- `TestServerFailIo`
- `TestClientFailTooManyBytes`
- `TestServerFailTooManyBytes`
- `TestClientFailTooFewBytes`
- `TestServerFailTooFewBytes`
- `TestClient_GracefulShutdown_FINFailedTooManyBytes`
- `TestServerFINFailedTooManyBytes`
- `TestClientSingleIo`
- `TestServerSingleIo_FIN`
- `TestServerSingleIo_RST`
- `TestServerSingleIo_RST_with_other_error`
- `TestClientMultipleIo`
- `TestServerMultipleIo`
- `TestClientOverlappingMultipleIo`
- `TestServerOverlappingMultipleIo`

## ctsConfigUnitTest

This project was named `ctsConfigPatternEngineUnitTest`. These legacy-only option/default/engine checks and the absence-only help check were removed.

- `PatternEngine_OmittingTheOptionAfterTemplateGoesBackToLegacy`
- `PatternEngine_LegacyWithUdpIsNotRejectedByTheEngineCheck`
- `TemplateSendDelayCeiling_LegacyAcceptsLargeBurstDelay`
- `TemplateRateCap_LegacyAcceptsRatesOverTheCap`
- `TemplateSendDelayCeiling_LegacyAcceptsTheRateLimitsTemplateRejects`
- `MsgWaitAll_LegacyDefaultIsStillAlwaysOn`
- `MsgWaitAll_LegacyIsUnchanged`
- `Help_PatternEngineDoesNotClaimUdpUnsupported`

## ctsIOPatternFactoryUnitTest

Legacy-only factory or oracle checks, and tests of the removed one-line buffer accessors. Factory checks and RIO registration are retained.

- `Interface_LegacyEngine`
- `Factory_DefaultEngineIsLegacy`
- `Factory_LegacyBuildsEachTcpPatternRegardlessOfRole`
- `Factory_LegacyIgnoresRateAndBurstSettings`
- `SampleOrder_TemplateMatchesLegacy`
- `Factory_LegacyMediaStreamStillReturnsLegacyServerAndClient`
- `SendBuffer_ReturnsTheTaskBufferForASend`
- `SendBuffer_IsCallableOnAConstTask`
- `RecvBuffer_ReturnsTheWritableTaskBufferForARecv`
- `Accessors_IgnoreOffsetAndLength`
- `Accessors_AreNoexcept`

## ctsIOPatternPatternPolicyUnitTest

- `InitialIdealSendBacklogIsMaxBufferTimesPrePostSends`
- `InitialIdealSendBacklogIsMaxBufferWhenPrePostSendsIsZero`

## ctsIOPatternProtocolPolicyUnitTest

Legacy state coexistence/oracle only; the retained policy tests use hard-coded expectations.

- `LegacyIoPatternStateCoexistsWithProtocolPolicy`

## ctsIOPatternRateLimitPolicyUnitTest

Legacy-only characterization/oracle tests, and tests that duplicated a retained `Script_*` test.

- `Legacy_WithinBudgetAtOneInstant`
- `Legacy_FillExactlyThenRestOfFutureQuantumReleased`
- `Legacy_StrictBoundaryAtExactlyOnePeriod`
- `Legacy_StrictBoundaryContrastJustBeforePeriod`
- `Legacy_OverBudgetAfterFullQuantum`
- `Legacy_MultiQuantumBufferCarriesRemainder`
- `Legacy_IdleGapClampErasesBytes`
- `Legacy_IdleGapPartialAdjust`
- `Legacy_FirstSendLongAfterCtorKeepsCtorGrid`
- `Legacy_SlowSenderLargeBufferIgnoresElapsedTime`
- `Legacy_LowRateLongPeriod`
- `Legacy_ConnectionIdSendNotPaced`
- `Legacy_DuplexInterleavedRecvNotPaced`
- `Legacy_CompletionMessageSendNotPaced`
- `Legacy_RateSampledBeforeQuantumStart`
- `Legacy_RateSampledOnceAtConstruction`
- `Legacy_PeriodReadOnEverySend`
- `Legacy_NegativeRateNotPaced`
- `Legacy_TruncatedZeroBudgetNotPaced`
- `Legacy_ZeroRateNotPaced`
- `Legacy_Burst_CountOneDelaysEverySend`
- `Legacy_Burst_CountTwoDelaysEverySecondSend`
- `Legacy_Burst_CountThreeDelaysEveryThirdSend`
- `Legacy_Burst_CountReArmedFromLiveConfig`
- `Legacy_Burst_DelayCopiedAtConstruction`
- `Legacy_Burst_NegativeRateUsesBurst`
- `Legacy_Burst_ZeroDelayNeverDelays`
- `Legacy_Burst_CountOneRaisedToTwo`
- `Legacy_Burst_CountFourDelaysEveryFourthSend`
- `Legacy_PositiveRateIgnoresBurst`
- `Legacy_Burst_RecvNotCounted`
- `Legacy_Burst_ControlSendsNotCounted`
- `Differential_RateSampledBeforeQuantumStart`
- `Differential_PeriodReadOnEverySend`
- `Policy_NegativeRateNotPaced`
- `Policy_TruncatedZeroBudgetNotPaced`
- `Policy_ZeroRateNotPaced`

## ctsIOPatternUdpUnitTest

Comparisons with the legacy sender and tests of the removed framing helpers.

- `StartMessageMatchesLegacy`
- `SplitFrameBoundaries`
- `SplitFrameMatchesLegacySendRequests`

## ctsIOPatternVerificationPolicyUnitTest

`VerifyNone` no longer has a `Verify` to test.

- `V09_VerifyNoneAlwaysPasses`

## Renamed rather than deleted

These tests remain under a new name. Most former names compared against the legacy engine; their replacements use hard-coded expectations.

| Project | Former name → current name |
| --- | --- |
| Config | `PatternEngine_DefaultIsLegacy` → `Listen_DefaultsToPushPattern`; `PatternEngine_LegacyAndTemplateAreAccepted` → `RemovedPatternEngineOption_LegacyAndTemplateValuesAreRejected`; `PatternEngine_ValueAndOptionAreCaseInsensitive` → `RemovedPatternEngineOption_IsRejectedRegardlessOfCase`; `PatternEngine_UnknownValueThrows` → `RemovedPatternEngineOption_UnknownValuesThrow`; `PatternEngine_TemplateIsAcceptedForEveryTcpPattern` → `Listen_EveryTcpPatternIsAccepted`; `PatternEngine_TemplateWithUdpIsAcceptedForServers` → `Udp_ServerDefaultsAreAccepted`; `PatternEngine_TemplateWithUdpIsAcceptedForClientsToo` → `Udp_ClientDefaultsAreAccepted`; `PatternEngine_TemplateWithMediaStreamOrNoIoSetOnTcpIsRejectedAndLegacyDoesNotAcceptThemEither` → `Tcp_MediaStreamOrNoIoSetPatternIsRejected`; `PatternEngine_UdpDefaultRemainsLegacyAndBothEnginesAcceptMediaStream` → `Udp_DefaultsToMediaStreamPattern`; `PatternEngine_TemplateAcceptsEveryReachableVerifyAndSharedBufferCombination` → `VerifyData_NeverUsesASharedReceiveBuffer`; `PatternEngine_TemplateUdpWithPrePostRecvsDoesNotDefaultMsgWaitAll` → `Udp_PrePostRecvsDoesNotDefaultMsgWaitAll`; `PatternEngine_TemplateUdpRejectsListenCompat` → `Udp_RejectsListenCompat`; `TemplateSendDelayCeiling_HugePeriodRejectedByTemplateAcceptedByLegacy` → `SendDelayCeiling_HugePeriodRejected`; `TemplateSendDelayCeiling_PositiveRateWithZeroBudgetIsRejectedByBothEnginesNotByTheCeiling` → `SendDelayCeiling_PositiveRateWithZeroBudgetIsRejectedNotByTheCeiling`; the other `TemplateSendDelayCeiling_*`, `TemplateRateCap_*` and `MsgWaitAll_Template*` tests dropped `Template` from the name; `Banner_ReportsUndoubledReceiveMemoryForWaitAllNoVerifyAndLegacy` → `Banner_ReportsUndoubledReceiveMemoryForWaitAllAndNoVerify`; `Banner_UdpTemplateReportsPatternEngineAndMediaStreamAndOmitsCompletionMode` → `Banner_UdpReportsMediaStreamAndOmitsCompletionMode`; `VerifyData_WithMoreThanOneReceive_TemplateAcceptsAndLegacyRejects` → `VerifyData_WithMoreThanOneReceiveIsAccepted` |
| Factory | `BothEngines_ShareOneStatusType` → `Engines_ShareOneStatusType`; `Interface_TemplateEngine` → `Interface_TcpEngine`; `GetRioBufferIdCount_HeapIsZeroOnBothEngines` → `GetRioBufferIdCount_HeapIsZero`; `GetRioBufferIdCount_RioMatchesLegacy` → `GetRioBufferIdCount_RioRegistersConfiguredSendDepth`; `SampleOrder_TemplateNoPacingDrawsOneRateSampleAfterTransferSize` → `SampleOrder_NoPacingDrawsNoRateSample` and `SampleOrder_ThrottleDrawsOneRateSampleAfterTransferSize`; the `Factory_Template*` tests dropped `Template` from the name |
| Pattern policy | The `..._MatchesLegacy*` tests dropped that suffix (`ReceiverPostsOneRecvPerSlotThenNothing_Push`/`_Pull`, `DuplexPostsOneRecvPerSlotThenSends`, `PushPull_IncludingPartialCompletions`); `Duplex_OddTotalMatchesLegacy` → `Duplex_OddTotalReservesBothBudgets`; `InitialIdealSendBacklogAllowsTheSameSendsAsLegacy` → `InitialIdealSendBacklogAllowsTheConfiguredSends`; `P4_PartialSendsDoNotStallThePolicyWhereLegacyStalls` → `P4_PartialSendsDoNotStallThePolicy` |
| Protocol policy | `D7_CompletedTaskMatchesLegacyState*` → `D7_CompletedTaskMatchesExpected*`; `T7_Client*AsksForTheLegacyIoSequence` → `T7_Client*AsksForTheExpectedIoSequence`; `IsCurrentStateMoreIo_*MatchesLegacyState` → `IsCurrentStateMoreIo_*` |
| Rate policy | The remaining `Differential_*` tests are now `Script_*`; `Differential_Burst_CountOneRaisedToTwoOnlyChangesLegacy` → `Script_Burst_CountOneRaisedToTwo` |
| TCP composed engine | `Differential_*` → `Transfer_*`; `D8_ProtocolErrorsAreRecognizedByLegacyIsProtocolError` → `D8_ProtocolErrorsAreRecognizedByIsProtocolError`; `P4_PartialSendsStallLegacyButNotTheTemplate` → `P4_PartialSendsDoNotStallTheEngine`; `Rio_BothEnginesRegisterOnlyTheConfiguredSendDepth` → `Rio_RegistersOnlyTheConfiguredSendDepth`; `RowS_AccessorIsInitializedOnceAndSharesTheLegacyBuffers` → `RowS_AccessorIsInitializedOnceAndSharesBuffers`; `SetIdealSendBacklog_MatchesLegacyWhenChangedMidTransfer` → `SetIdealSendBacklog_WhenChangedMidTransfer`; `T7_PushClientMatchesTheLegacyEngine` → `T7_PushClientGracefulCompletion`; `U9_ServerShortCompletionMessageSendFailsOnlyOnTemplate` → `U9_ServerShortCompletionMessageSendFails` |
| UDP engine | `UdpLockstep_ClientMixedFrames` → `ClientMixedFrames`; `UdpLockstep_ClientAllLost` → `ClientAllLost`; `UdpLockstep_ServerPacedFrames` → `ServerPacedFramesWithALateClockSendANegativeOffset`; `UdpLockstep_ServerIssuedFrameError` → `ServerIssuedFrameError`; `LegacyUdpClient_StopUnderLockDisarmsTimersAndBlocksRearmAndCallbacks` → `StopUnderLockDisarmsTimersAndBlocksRearmAndCallbacks`; `LegacyUdpClient_TimerCallbacksNoOpWhenParentSocketExpired` → `TimerCallbacksDoNothingOnceTheParentSocketExpired`; `LegacyUdpClient_DrainShutdownAndDestructorAreIdempotent` → `DrainShutdownAndDestructorAreIdempotent`; `ConnectionIdThenFramesWithTheLegacyOffsets` → `ConnectionIdThenFramesWithScheduleOffsets`; `JitterUsesTheSenderTimestampsTheLegacySenderWrites` → `JitterUsesTheSenderTimestampsFromTheDataHeader` |
| UDP framing | `DataHeaderLayoutAndRoundTrip` → `DataHeaderDecodesFromTheWireLayout`; `LegacySenderHeaderDecodesWithTheNewFraming` → `SenderHeaderDecodes` |
| Media stream protocol | `ConstructStart` → `StartTaskCarriesTheStartMessage` |
| Verification policy | `V11_NoHeapOperationsOnMatchOrVerifyNone` → `V11_NoHeapOperationsOnMatch` |
