using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    public static partial class PilotOfflinePipe
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(SafeFileHandle process, out uint exitCode);

        private static string IntegratedPhase(string kind, Guid session, byte step)
        {
            return kind + "|" + session.ToString("N") + "|" + step.ToString(CultureInfo.InvariantCulture);
        }

        private static void ExpectIntegratedControl(Stream control, string expected)
        {
            if (!string.Equals(PilotOfflineCustody.Read(control), expected, StringComparison.Ordinal))
                throw new InvalidDataException("Integrated session control mismatch.");
        }

        public static bool MatchesIntegratedRequest(string frame, byte step, Guid session, Guid store,
            Guid run, Guid attempt, Guid[] correlations)
        {
            if ((step != 3 && step != 5 && step != 7 && step != 9) ||
                correlations == null || correlations.Length != 4) return false;
            string expected = "REQUEST|" + Convert.ToBase64String(SessionFrame(step, session, store, run, attempt, correlations));
            return string.Equals(frame, expected, StringComparison.Ordinal);
        }

        // Only a disposable, provisioner-pinned wire actor may call this entry. Its private control streams
        // belong to the provisioner; neither is the authenticated pipe or the writer's receipt channel.
        public static void RunIntegratedWireActor(bool receiver, Guid locator, Guid session, uint peerId,
            long creation, string sid, Guid store, Guid run, Guid attempt, Guid[] correlations,
            Stream controlIn, Stream controlOut)
        {
            if (locator == Guid.Empty || session == Guid.Empty || peerId == 0 || creation <= 0 ||
                store == Guid.Empty || run == Guid.Empty || attempt == Guid.Empty ||
                correlations == null || correlations.Length != 4 || controlIn == null || controlOut == null)
                throw new ArgumentException("Invalid integrated wire bootstrap.");
            var ids = (Guid[])correlations.Clone();
            for (int i = 0; i < ids.Length; ++i)
                if (ids[i] == Guid.Empty || Array.IndexOf(ids, ids[i]) != i)
                    throw new ArgumentException("Invalid integrated request correlations.");

            string name = @"\\.\pipe\cts-pilot-offline-integrated-" + locator.ToString("N");
            using (SafeFileHandle pipe = receiver ? MakeServer(name, sid) :
                CreateFile(name, ClientAccess, 0, IntPtr.Zero, 3, Overlapped | IdentificationQos, IntPtr.Zero))
            {
                if (receiver)
                {
                    CheckPipe(pipe, true, sid);
                    PilotOfflineCustody.Write(controlOut, "READY|" + session.ToString("N"));
                    Transfer(pipe, Io.Connect, null);
                }
                using (SafeFileHandle peer = OpenPeer(pipe, receiver, peerId, creation, sid))
                {
                    if (!receiver) CheckPipe(pipe, false, sid);
                    for (byte step = 1; step <= 11; step += 2)
                    {
                        if (step > 1)
                            ExpectIntegratedControl(controlIn, IntegratedPhase("OFFER", session, step));

                        CheckAlive(peer.DangerousGetHandle());
                        byte[] request = SessionFrame(step, session, store, run, attempt, ids);
                        byte[] observation = SessionFrame((byte)(step + 1), session, store, run, attempt, ids);
                        var actual = new byte[SessionFrameSize];
                        if (receiver)
                        {
                            if (step > 1 && step < 11)
                                PilotOfflineCustody.Write(controlOut, IntegratedPhase("READWAIT", session, step));
                            Transfer(pipe, Io.Read, actual, true);
                            CheckAlive(peer.DangerousGetHandle());
                            ValidateSessionFrame(actual, request);
                            if (step > 1 && step < 11)
                            {
                                // The original owner must accept this exact request on its control lane.
                                // Any mismatch/failure exits without acknowledging or advancing the cursor.
                                string body = Convert.ToBase64String(actual);
                                PilotOfflineCustody.Write(controlOut, "REQUEST|" + body);
                                ExpectIntegratedControl(controlIn, "ACCEPT|" + body);
                            }
                            CheckAlive(peer.DangerousGetHandle());
                            Transfer(pipe, Io.Write, observation, true);
                        }
                        else
                        {
                            Transfer(pipe, Io.Write, request, true);
                            Transfer(pipe, Io.Read, actual, true);
                            CheckAlive(peer.DangerousGetHandle());
                            ValidateSessionFrame(actual, observation);
                        }
                        PilotOfflineCustody.Write(controlOut, IntegratedPhase("OBSERVED", session, step));
                    }
                    if (receiver)
                    {
                        try
                        {
                            Transfer(pipe, Io.Read, new byte[SessionFrameSize], true);
                            throw new InvalidDataException("Trailing integrated wire frame.");
                        }
                        catch (System.ComponentModel.Win32Exception error)
                        {
                            if (error.NativeErrorCode != BrokenPipe) throw;
                        }
                    }

                }
            }
        }

        internal static bool TryReadIntegratedExit(SafeFileHandle process, out uint exitCode)
        {
            exitCode = 0;
            return WaitForSingleObject(process.DangerousGetHandle(), 0) == 0 &&
                GetExitCodeProcess(process, out exitCode);
        }
    }

    [Flags]
    public enum PilotOfflineIntegratedLoss
    {
        None = 0, Provisioner = 1, Writer = 2, Receiver = 4, Requester = 8,
        IngressFull = 16, EgressFull = 32, Invalid = 64, Lease = 128,
        ServerEndpoint = 256, ClientEndpoint = 512
    }

    public sealed class PilotOfflineIntegratedGate
    {
        private const int LossMask = 1023;
        private const int ServerDispatch = 1024, ServerStart = 2048, ClientDispatch = 4096, ClientStart = 8192;
        private int word;

        public PilotOfflineIntegratedLoss Loss
        {
            get { return (PilotOfflineIntegratedLoss)(Volatile.Read(ref word) & LossMask); }
        }

        internal PilotOfflineIntegratedLoss SampleCloseLoss()
        {
            return (PilotOfflineIntegratedLoss)(Interlocked.CompareExchange(ref word, 0, 0) & LossMask);
        }

        public void PublishLoss(PilotOfflineIntegratedLoss loss)
        {
            int bits = (int)loss;
            if (bits == 0 || (bits & ~LossMask) != 0) throw new ArgumentOutOfRangeException("loss");
            int old;
            do
            {
                old = Volatile.Read(ref word);
                if ((old & bits) == bits) return;
            }
            while (Interlocked.CompareExchange(ref word, old | bits, old) != old);
        }

        // Only the owner calls this after its exact receipt and time/binding checks. The CAS is the
        // fixed local observation; neither a successful return nor a mailbox item is a launch permit.
        public bool TryRecord(bool client, bool finalStart)
        {
            int stage = client ? (finalStart ? ClientStart : ClientDispatch) :
                (finalStart ? ServerStart : ServerDispatch);
            int prerequisites = stage - ServerDispatch;
            return Interlocked.CompareExchange(ref word, prerequisites | stage, prerequisites) == prerequisites;
        }

        public bool HasRecorded(bool client, bool finalStart)
        {
            int stage = client ? (finalStart ? ClientStart : ClientDispatch) :
                (finalStart ? ServerStart : ServerDispatch);
            return (Volatile.Read(ref word) & stage) != 0;
        }
    }

    // Exactly one producer and one consumer per lane. No wait or lock is taken by the owner.
    public sealed class PilotOfflineIntegratedMailbox
    {
        private readonly string[] items = new string[4];
        private readonly PilotOfflineIntegratedGate gate;
        private readonly PilotOfflineIntegratedLoss full;
        private int head, tail;

        public PilotOfflineIntegratedMailbox(PilotOfflineIntegratedGate gate, bool toOwner)
        {
            if (gate == null) throw new ArgumentNullException("gate");
            this.gate = gate;
            full = toOwner ? PilotOfflineIntegratedLoss.IngressFull : PilotOfflineIntegratedLoss.EgressFull;
        }

        public bool TryWrite(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length > 700) throw new ArgumentException("Invalid mailbox value.");
            int next = tail;
            if (unchecked(next - Volatile.Read(ref head)) == items.Length)
            {
                gate.PublishLoss(full);
                return false;
            }
            items[next & (items.Length - 1)] = value;
            Volatile.Write(ref tail, unchecked(next + 1));
            return true;
        }

        public bool TryRead(out string value)
        {
            int next = head;
            if (next == Volatile.Read(ref tail)) { value = null; return false; }
            int slot = next & (items.Length - 1);
            value = items[slot];
            items[slot] = null;
            Volatile.Write(ref head, unchecked(next + 1));
            return true;
        }
    }

    // Confine blocking stream reads to an adapter in its owning disposable process.
    // Disposal of the owning process, not the owner loop, bounds a stuck read.
    public sealed class PilotOfflineIntegratedIngress
    {
        private readonly PilotOfflineIntegratedGate gate;
        private readonly PilotOfflineIntegratedLoss source;
        private readonly PilotOfflineIntegratedMailbox inbox;
        private int started;

        public PilotOfflineIntegratedIngress(PilotOfflineIntegratedGate gate, PilotOfflineIntegratedLoss source)
        {
            if (source != PilotOfflineIntegratedLoss.Provisioner && source != PilotOfflineIntegratedLoss.Writer &&
                source != PilotOfflineIntegratedLoss.Receiver && source != PilotOfflineIntegratedLoss.Requester)
                throw new ArgumentOutOfRangeException("source");
            this.gate = gate;
            this.source = source;
            inbox = new PilotOfflineIntegratedMailbox(gate, true);
        }

        public Task Start(Stream input)
        {
            if (input == null) throw new ArgumentNullException("input");
            if (Interlocked.Exchange(ref started, 1) != 0) throw new InvalidOperationException("Ingress already started.");
            return Task.Factory.StartNew(() =>
            {
                try
                {
                    while (true)
                    {
                        string line = PilotOfflineCustody.Read(input);
                        if (line == null) break;
                        inbox.TryWrite(line); // Full publishes loss; keep draining so later evidence is still observable.
                    }
                }
                finally { gate.PublishLoss(source); }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public bool TryRead(out string line) { return inbox.TryRead(out line); }
    }

    public sealed class PilotOfflineIntegratedEgress
    {
        private readonly PilotOfflineIntegratedGate gate;
        private readonly PilotOfflineIntegratedMailbox queue;
        private readonly string[] critical = new string[4];
        private readonly int[] reserved = new int[4];
        private int finished;
        private PilotOfflineIntegratedProbeRelay wedge;
        public PilotOfflineIntegratedEgress(PilotOfflineIntegratedGate gate)
        {
            this.gate = gate;
            queue = new PilotOfflineIntegratedMailbox(gate, false);
        }

        public Task Start(Stream stream)
        {
            return Task.Factory.StartNew(() =>
            {
                try
                {
                    while (true)
                    {
                        bool done = Volatile.Read(ref finished) != 0;
                        string line = null;
                        for (int i = 0; i < critical.Length && line == null; ++i)
                        {
                            line = Interlocked.Exchange(ref critical[i], null);
                            if (line != null && i >= 2)
                            {
                                string start = Interlocked.Exchange(ref critical[i - 2], null);
                                if (start != null) PilotOfflineCustody.Write(stream, start);
                            }
                        }
                        var faultProbe = Volatile.Read(ref wedge);
                        if (faultProbe != null)
                        {
                            // Fill the real redirected stdout pipe, not either ordinary mailbox.
                            string fill = "BACKPRESSURE|" + new string('X', 670);
                            for (int n = 1; n <= 1024; ++n)
                            {
                                faultProbe.Publish(ProbeField.WriteEntered, n);
                                PilotOfflineCustody.Write(stream, fill);
                                faultProbe.Publish(ProbeField.WriteReturned, n);
                            }
                            throw new IOException("Report sink did not wedge within the fixed probe bound.");
                        }
                        if (line != null || queue.TryRead(out line)) PilotOfflineCustody.Write(stream, line);
                        else if (done) return;
                        else Thread.Sleep(2);
                    }
                }
                catch { gate.PublishLoss(PilotOfflineIntegratedLoss.EgressFull); throw; }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public bool Send(string line) { return queue.TryWrite(line); }

        public void WedgeForProbe(PilotOfflineIntegratedProbeRelay probe) { Volatile.Write(ref wedge, probe); }

        // Distinct one-use slots for both recorded starts and both stops, independent of ordinary capacity.
        // Starts precede stops in the drain order; physical channel failure still means delivery is unknown.
        public bool SendCritical(bool client, bool stop, string line)
        {
            int slot = (client ? 1 : 0) + (stop ? 2 : 0);
            if (Interlocked.CompareExchange(ref reserved[slot], 1, 0) != 0) return false;
            Volatile.Write(ref critical[slot], line);
            return true;
        }

        public void Finish() { Volatile.Write(ref finished, 1); }
    }

    public static class PilotOfflineIntegratedWatch
    {
        // Hold restricted original handles before the loop, then publish directly into the gate.
        public static void Start(PilotOfflineIntegratedGate gate, PilotOfflineIntegratedLoss source,
            uint id, long created, string sid, PilotOfflineIntegratedProbeRelay probe = null)
        {
            SafeFileHandle peer = PilotOfflinePipe.HoldCustodyPeer(id, created, sid);
            try
            {
                Task.Factory.StartNew(() =>
                {
                    using (peer)
                    {
                        try
                        {
                            while (PilotOfflinePipe.CustodyPeerAlive(peer)) Thread.Sleep(5);
                        }
                        finally
                        {
                            gate.PublishLoss(source);
                            uint code;
                            if (probe != null && source == PilotOfflineIntegratedLoss.Provisioner &&
                                PilotOfflinePipe.TryReadIntegratedExit(peer, out code))
                                probe.Publish(ProbeField.ProvisionerHandleExited, 1);
                        }
                    }
                }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
            catch { peer.Dispose(); throw; }
        }
    }

    public enum ProbeField
    {
        Permit, ActorsReady, ProvisionerPid, ProvisionerCreated, SupervisorPid, SupervisorCreated,
        WriterPid, WriterCreated, ReceiverPid, ReceiverCreated, RequesterPid, RequesterCreated,
        ServerPid, ServerCreated, ClientPid, ClientCreated, ProvisionerHandleExited,
        StartBoundary, Anchor, DecisionBefore, DecisionAt, CloseBefore, CloseAt, Decision, Loss,
        Writes, StartedMask, ExitMask, WriteEntered, WriteReturned, Report, PipePending, Count
    }

    // Test-only witness. The controller creates and owns the mapping before releasing the fixture.
    // This is observation of trusted same-SID actors, not an admission channel or persistence store.
    public sealed class PilotOfflineIntegratedProbe : IDisposable
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(SafeHandle process, SafeHandle job, out bool member);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool PeekNamedPipe(SafeHandle pipe, IntPtr unused, int length, IntPtr read,
            out int available, IntPtr remaining);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(SafeHandle pipe, byte[] bytes, int length, out int written, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeHandle process, uint milliseconds);

        private readonly MemoryMappedFile map;
        private readonly MemoryMappedViewAccessor view;
        private static string Name(Guid id)
        {
            if (id == Guid.Empty) throw new ArgumentException("Missing witness ID.");
            return @"Local\cts-pilot-offline-probe-" + id.ToString("N");
        }

        private PilotOfflineIntegratedProbe(MemoryMappedFile map)
        {
            this.map = map;
            try { view = map.CreateViewAccessor(0, (int)ProbeField.Count * 8); }
            catch { map.Dispose(); throw; }
        }

        public static PilotOfflineIntegratedProbe Create(Guid id)
        {
            return new PilotOfflineIntegratedProbe(MemoryMappedFile.CreateNew(Name(id), (int)ProbeField.Count * 8));
        }

        public static PilotOfflineIntegratedProbe Open(Guid id)
        {
            return new PilotOfflineIntegratedProbe(MemoryMappedFile.OpenExisting(Name(id)));
        }

        private static long Offset(ProbeField field)
        {
            if (field < 0 || field >= ProbeField.Count) throw new ArgumentOutOfRangeException("field");
            return (int)field * 8L;
        }

        public long Read(ProbeField field) { return view.ReadInt64(Offset(field)); }
        public void Write(ProbeField field, long value) { view.Write(Offset(field), value); }

        public static bool IsMember(SafeHandle process, SafeHandle job)
        {
            bool member;
            if (!IsProcessInJob(process, job, out member))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return member;
        }

        public static int Unread(SafeHandle pipe)
        {
            int available;
            if (!PeekNamedPipe(pipe, IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            return available;
        }

        public static Task<int> BeginClosedInputProbe(SafeHandle pipe, string frame)
        {
            return BeginEvidenceWrite(pipe, frame, null, 0, null);
        }

        // Use the original synchronous redirected pipe. WriteFile, unlike the Desktop
        // managed pipe stream, preserves the kernel's broken-pipe result.
        public static Task<int> BeginEvidenceWrite(SafeHandle pipe, string frame, SafeHandle closeGate,
            uint gateBudget, TaskCompletionSource<bool> engaged)
        {
            byte[] bytes = PilotOfflineCustody.Frame(frame);
            return Task.Factory.StartNew(() =>
            {
                if (closeGate != null)
                {
                    // Only CloseDuringEvidence models an engaged sender whose transport
                    // dispatch loses to close. This wait is not a pending kernel write.
                    engaged.SetResult(true);
                    if (WaitForSingleObject(closeGate, gateBudget) != 0)
                        throw new IOException("Original supervisor close gate did not settle.");
                }
                int written;
                if (!WriteFile(pipe, bytes, bytes.Length, out written, IntPtr.Zero))
                    return Marshal.GetLastWin32Error();
                if (written != bytes.Length) throw new IOException("Incomplete integrated evidence write.");
                return 0;
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public void Dispose() { view.Dispose(); map.Dispose(); }
    }

    // The owner and egress worker only publish to resident slots. A separate adapter copies values to
    // the external witness. No mapped-file read/write or acknowledgment lies on the owner deadline path.
    public sealed class PilotOfflineIntegratedProbeRelay
    {
        private readonly long[] values = new long[(int)ProbeField.Count];
        private readonly PilotOfflineIntegratedProbe witness;
        private readonly Task drain;
        private int finished;

        public PilotOfflineIntegratedProbeRelay(PilotOfflineIntegratedProbe witness)
        {
            this.witness = witness;
            drain = Task.Factory.StartNew(() =>
            {
                var previous = new long[values.Length];
                while (true)
                {
                    bool done = Volatile.Read(ref finished) != 0;
                    for (int n = (int)ProbeField.ProvisionerHandleExited; n < values.Length; ++n)
                    {
                        long value = Interlocked.Read(ref values[n]);
                        if (value == previous[n]) continue;
                        this.witness.Write((ProbeField)n, value);
                        previous[n] = value;
                    }
                    if (done) return;
                    Thread.Sleep(2);
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public void Publish(ProbeField field, long value)
        {
            Interlocked.Exchange(ref values[(int)field], value);
        }

        public bool Finish(int budget)
        {
            Volatile.Write(ref finished, 1);
            return drain.Wait(budget);
        }
    }

    // Owner-local timestamps use the owner's monotonic sample; never accept a timestamp from a peer.
    public sealed class PilotOfflineIntegratedWindow
    {
        private long now = -1, anchor = -1;
        public long Anchor { get { return anchor; } }
        public string Decision { get; private set; }
        public bool Closed { get; private set; }
        public PilotOfflineIntegratedLoss CloseLoss { get; private set; }

        public bool TrySample(long sample)
        {
            if (sample < 0 || sample < now) return false;
            now = sample;
            return true;
        }

        public bool TryAnchor()
        {
            if (anchor >= 0 || now < 0) return false;
            anchor = now;
            return true;
        }

        public bool DecisionDue { get { return anchor >= 0 && now - anchor >= 900000; } }
        public bool EvidenceEnded { get { return anchor >= 0 && now - anchor >= 1500000; } }

        public bool TryFreeze(bool dispatched, bool unresolved, bool stopReserved)
        {
            if (!DecisionDue || Decision != null) return false;
            Decision = !dispatched ? "NotDispatched" :
                !unresolved ? "ExitConfirmed" : stopReserved ? "StopUnknown" : "Unknown";
            return true;
        }

        public bool TryClose() { return TryClose(null); }

        public bool TryClose(PilotOfflineIntegratedGate gate)
        {
            if (!EvidenceEnded || Decision == null || Closed) return false;
            // Only the owner closes the window. The atomic read orders close against concurrent loss publishers.
            if (gate != null) CloseLoss = gate.SampleCloseLoss();
            Closed = true;
            return true;
        }
    }

    // Provisioner-side only. One original pre-pinned disposable child per slot, never a PID lookup from evidence.
    // Logical guardian/child IDs are synthetic correlations; the held handle is the source of exit evidence.
    public sealed class PilotOfflineIntegratedStopSlot : IDisposable
    {
        [DllImport("kernel32.dll")]
        private static extern uint WaitForSingleObject(SafeHandle process, uint milliseconds);
        private const uint WaitTimeout = 258;

        private readonly SafeFileHandle child;
        private readonly string key;
        private readonly Stream input, output;
        private int probeReserved, reserved, sent, deliveryRead, delivered;

        public PilotOfflineIntegratedStopSlot(Guid run, Guid attempt, bool client, Guid start, Guid guardian,
            Guid childId, uint pid, long created, string sid, Stream pinnedChildInput, Stream pinnedChildOutput)
        {
            if (run == Guid.Empty || attempt == Guid.Empty || start == Guid.Empty ||
                guardian == Guid.Empty || childId == Guid.Empty || pinnedChildInput == null || pinnedChildOutput == null)
                throw new ArgumentException("Missing stop identity or private channel.");
            key = string.Format(CultureInfo.InvariantCulture, "{0:N}|{1:N}|{2}|{3:N}|{4:N}|{5:N}|{6}|{7}",
                run, attempt, client ? "Client" : "Server", start, guardian, childId, pid, created);
            child = PilotOfflinePipe.HoldCustodyPeer(pid, created, sid);
            input = pinnedChildInput;
            output = pinnedChildOutput;
        }

        public string Key { get { return key; } }
        public bool Reserved { get { return Volatile.Read(ref reserved) != 0; } }
        public bool Sent { get { return Volatile.Read(ref sent) != 0; } }
        public bool Delivered { get { return Volatile.Read(ref delivered) != 0; } }

        // Off-owner adapter only. Consume before I/O, including ambiguous write/flush failure.
        public bool TrySend(string requestedKey)
        {
            bool attemptStarted;
            return TrySend(requestedKey, null, null, 0, CancellationToken.None, out attemptStarted);
        }

        private bool TrySend(string requestedKey, SafeHandle owner, Stopwatch watch, long budgetMilliseconds,
            CancellationToken close, out bool attemptStarted)
        {
            attemptStarted = false;
            if (!string.Equals(key, requestedKey, StringComparison.Ordinal) ||
                Interlocked.CompareExchange(ref reserved, 1, 0) != 0) return false;
            if (!PilotOfflinePipe.CustodyPeerAlive(child)) return false;
            // Check the held original owner and deadline again at dispatch; an exit can still race the write.
            if (owner != null && (owner.IsClosed || owner.IsInvalid || WaitForSingleObject(owner, 0) != WaitTimeout ||
                watch.ElapsedMilliseconds >= budgetMilliseconds)) return false;
            if (close.IsCancellationRequested) return false;
            attemptStarted = true;
            PilotOfflineCustody.Write(input, "STOP|" + key);
            Volatile.Write(ref sent, 1);
            return true;
        }

        // Same serial adapter as TrySend. A stalled observation must not hold up the owner or exit watcher.
        private string ReadDelivery()
        {
            if (!Sent || Interlocked.CompareExchange(ref deliveryRead, 1, 0) != 0) return "UNKNOWN";
            string line = PilotOfflineCustody.Read(output);
            if (string.Equals(line, "HELD|" + key, StringComparison.Ordinal)) return "HELD";
            if (!string.Equals(line, "DELIVERED|" + key, StringComparison.Ordinal)) return "UNKNOWN";
            Volatile.Write(ref delivered, 1);
            return "DELIVERED";
        }

        public Task<string> BeginStop(string requestedKey)
        {
            return BeginStop(requestedKey, null, null, 0, CancellationToken.None);
        }

        public Task<string> BeginStop(string requestedKey, SafeHandle owner, Stopwatch watch, long budgetMilliseconds,
            CancellationToken close)
        {
            return Task.Factory.StartNew(() =>
            {
                bool attemptStarted = false;
                try
                {
                    return TrySend(requestedKey, owner, watch, budgetMilliseconds, close, out attemptStarted) ?
                        ReadDelivery() : "UNAVAILABLE";
                }
                catch
                {
                    if (attemptStarted) return "UNKNOWN";
                    throw;
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public Task<bool> BeginProbe()
        {
            if (Interlocked.CompareExchange(ref probeReserved, 1, 0) != 0)
                throw new InvalidOperationException("Readiness probe already reserved.");
            return Task.Factory.StartNew(() =>
            {
                if (!PilotOfflinePipe.CustodyPeerAlive(child)) return false;
                PilotOfflineCustody.Write(input, "PROBE|" + key);
                return string.Equals(PilotOfflineCustody.Read(output), "READY|" + key, StringComparison.Ordinal);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public Task ReleaseLateInertChild()
        {
            return Task.Factory.StartNew(() =>
            {
                if (!Sent || Delivered || !PilotOfflinePipe.CustodyPeerAlive(child))
                    throw new InvalidOperationException("No live held inert role to release.");
                PilotOfflineCustody.Write(input, "EXITNOW|" + key);
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public bool TryObserveExit(out uint exitCode)
        {
            return PilotOfflinePipe.TryReadIntegratedExit(child, out exitCode);
        }

        public void Dispose() { child.Dispose(); }
    }
}
