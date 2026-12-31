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

Legacy-only option/default/engine checks; the option is rejected and template-only configuration tests are retained.

- `PatternEngine_OmittingTheOptionAfterTemplateGoesBackToLegacy`
- `PatternEngine_LegacyWithUdpIsNotRejectedByTheEngineCheck`
- `TemplateSendDelayCeiling_LegacyAcceptsLargeBurstDelay`
- `TemplateRateCap_LegacyAcceptsRatesOverTheCap`
- `TemplateSendDelayCeiling_LegacyAcceptsTheRateLimitsTemplateRejects`
- `MsgWaitAll_LegacyDefaultIsStillAlwaysOn`
- `MsgWaitAll_LegacyIsUnchanged`

## ctsIOPatternFactoryUnitTest

Legacy-only factory or oracle checks; template factory checks and RIO registration are retained.

- `Interface_LegacyEngine`
- `Factory_DefaultEngineIsLegacy`
- `Factory_LegacyBuildsEachTcpPatternRegardlessOfRole`
- `Factory_LegacyIgnoresRateAndBurstSettings`
- `SampleOrder_TemplateMatchesLegacy`
- `Factory_LegacyMediaStreamStillReturnsLegacyServerAndClient`

## ctsIOPatternProtocolPolicyUnitTest

Legacy state coexistence/oracle only; the retained policy tests use hard-coded expectations.

- `LegacyIoPatternStateCoexistsWithProtocolPolicy`

## ctsIOPatternRateLimitPolicyUnitTest

Legacy-only characterization/oracle tests; hard-coded template pacing and burst scripts are retained.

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

## ctsIOPatternUdpUnitTest

Legacy-only lockstep and UDP client teardown tests; standalone template engine, policy and production-service tests remain.

- `UdpLockstep_ClientMixedFrames`
- `UdpLockstep_ClientAllLost`
- `UdpLockstep_ServerPacedFrames`
- `UdpLockstep_ServerIssuedFrameError`
- `LegacyUdpClient_StopUnderLockDisarmsTimersAndBlocksRearmAndCallbacks`
- `LegacyUdpClient_TimerCallbacksNoOpWhenParentSocketExpired`
- `LegacyUdpClient_DrainShutdownAndDestructorAreIdempotent`

## Renamed rather than deleted

Mixed tests with retained template assertions were renamed in config, factory, protocol, pattern and TCP test projects to remove obsolete legacy-comparison wording. The UDP lockstep cases were removed because their assertions required the deleted legacy engine; standalone template UDP tests remain.

The following former names were reworked to test the sole engine or reject the removed option; they are listed here to distinguish renames/replacements from the deletions above.

| Project | Former test names |
| --- | --- |
| Config | `PatternEngine_DefaultIsLegacy` (now `PatternEngine_DefaultUsesTemplate`); `PatternEngine_LegacyAndTemplateAreAccepted` (now `PatternEngine_LegacyAndTemplateAreRejected`); `PatternEngine_TemplateIsAcceptedForEveryTcpPattern` (now `PatternEngine_EveryTcpPatternIsAcceptedWithoutTheRemovedOption`); `PatternEngine_ValueAndOptionAreCaseInsensitive` (now `PatternEngine_RemovedOptionIsRejectedRegardlessOfCase`); `PatternEngine_TemplateWithMediaStreamOrNoIoSetOnTcpIsRejectedAndLegacyDoesNotAcceptThemEither` (now `PatternEngine_MediaStreamOrNoIoSetOnTcpIsRejected`); `PatternEngine_UdpDefaultRemainsLegacyAndBothEnginesAcceptMediaStream` (now `PatternEngine_UdpDefaultsToMediaStream`); `TemplateSendDelayCeiling_HugePeriodRejectedByTemplateAcceptedByLegacy` (now `TemplateSendDelayCeiling_HugePeriodRejected`); `TemplateSendDelayCeiling_PositiveRateWithZeroBudgetIsRejectedByBothEnginesNotByTheCeiling` (now `TemplateSendDelayCeiling_PositiveRateWithZeroBudgetIsRejectedNotByTheCeiling`); `Banner_ReportsUndoubledReceiveMemoryForWaitAllNoVerifyAndLegacy` (now `Banner_ReportsUndoubledReceiveMemoryForWaitAllAndNoVerify`); `Banner_UdpTemplateReportsPatternEngineAndMediaStreamAndOmitsCompletionMode` (now `Banner_UdpReportsMediaStreamAndOmitsCompletionMode`); `Help_PatternEngineDoesNotClaimUdpUnsupported` (now `Help_OmitsRemovedPatternEngine`); `VerifyData_WithMoreThanOneReceive_TemplateAcceptsAndLegacyRejects` (now `VerifyData_WithMoreThanOneReceiveIsAccepted`) |
| Factory | `BothEngines_ShareOneStatusType` (now `TemplateEngines_ShareOneStatusType`); `GetRioBufferIdCount_HeapIsZeroOnBothEngines` (now `GetRioBufferIdCount_HeapIsZero`); `GetRioBufferIdCount_RioMatchesLegacy` (now `GetRioBufferIdCount_RioRegistersConfiguredSendDepth`) |
| Pattern policy | `DuplexPostsOneRecvPerSlotThenSends_MatchesLegacy`; `Duplex_OddTotalMatchesLegacy`; `InitialIdealSendBacklogAllowsTheSameSendsAsLegacy`; `P4_PartialSendsDoNotStallThePolicyWhereLegacyStalls`; `PushPull_MatchesLegacyIncludingPartialCompletions`; `ReceiverPostsOneRecvPerSlotThenNothing_MatchesLegacyPull`; `ReceiverPostsOneRecvPerSlotThenNothing_MatchesLegacyPush` (all retain hard-coded policy expectations) |
| Protocol policy | `D7_CompletedTaskMatchesLegacyStateOnProtocolErrors`; `D7_CompletedTaskMatchesLegacyStateOnTheClientGracefulPath`; `D7_CompletedTaskMatchesLegacyStateOnTheClientHardPath`; `D7_CompletedTaskMatchesLegacyStateOnTheServerPath`; `IsCurrentStateMoreIo_ClientGracefulMatchesLegacyState`; `IsCurrentStateMoreIo_ClientHardMatchesLegacyState`; `IsCurrentStateMoreIo_ServerMatchesLegacyState`; `T7_ClientGracefulAsksForTheLegacyIoSequence`; `T7_ClientHardAsksForTheLegacyIoSequence` (the retained tests use hard-coded policy expectations) |
| Rate policy | The 27 former `Differential_*` tests were renamed `Script_*`; their hard-coded pacing/burst expectations remain. The former `Differential_Burst_CountOneRaisedToTwoOnlyChangesLegacy` became `Script_Burst_CountOneRaisedToTwo` and retains the template's explicit U5 expectations. |
| TCP composed engine | `D8_ProtocolErrorsAreRecognizedByLegacyIsProtocolError` (now `D8_ProtocolErrorsAreRecognizedByIsProtocolError`); `P4_PartialSendsStallLegacyButNotTheTemplate` (now `P4_PartialSendsDoNotStallTheTemplate`); `Rio_BothEnginesRegisterOnlyTheConfiguredSendDepth` (now `Rio_RegistersOnlyTheConfiguredSendDepth`); `RowS_AccessorIsInitializedOnceAndSharesTheLegacyBuffers` (now `RowS_AccessorIsInitializedOnceAndSharesBuffers`); `SetIdealSendBacklog_MatchesLegacyWhenChangedMidTransfer` (now `SetIdealSendBacklog_WhenChangedMidTransfer`); `T7_PushClientMatchesTheLegacyEngine` (now `T7_PushClientGracefulCompletion`); `U9_ServerShortCompletionMessageSendFailsOnlyOnTemplate` (now `U9_ServerShortCompletionMessageSendFails`) |
