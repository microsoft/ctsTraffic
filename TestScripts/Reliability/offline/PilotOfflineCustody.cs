using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    public static partial class PilotOfflinePipe
    {
        internal static SafeFileHandle HoldCustodyPeer(uint pid, long created, string sid)
        {
            SafeFileHandle handle = OpenProcess(PeerAccess, false, pid);
            try
            {
                CheckPrivate(handle);
                string actual = Pin(handle.DangerousGetHandle(), pid, sid);
                if (actual != pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" +
                    created.ToString(System.Globalization.CultureInfo.InvariantCulture))
                    throw new InvalidOperationException("Custody process creation time mismatch.");
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        internal static bool CustodyPeerAlive(SafeFileHandle peer)
        {
            return WaitForSingleObject(peer.DangerousGetHandle(), 0) == WaitTimeout;
        }
    }

    public sealed class PilotOfflineCustody
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long PerProcessTime, PerJobTime;
            public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits
        {
            public BasicLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, int length);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeHandle process);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        // One reader and one writer per mailbox. The owner never takes an adapter's lock.
        private sealed class Mailbox
        {
            private readonly string[] items = new string[4];
            private int head, tail;

            public bool TryWrite(string value)
            {
                int next = tail;
                if (next - Volatile.Read(ref head) == items.Length) return false;
                items[next % items.Length] = value;
                Volatile.Write(ref tail, next + 1);
                return true;
            }

            public bool TryRead(out string value)
            {
                int next = head;
                if (next == Volatile.Read(ref tail)) { value = null; return false; }
                int slot = next % items.Length;
                value = items[slot];
                items[slot] = null;
                Volatile.Write(ref head, next + 1);
                return true;
            }
        }

        private const int MaximumLine = 700;
        private const int InputLost = 1, OutputLost = 2, ActorLost = 4, IngressFull = 8, EgressFull = 16, Invalid = 32;
        private const int LossMask = 63, AttemptObserved = 64;
        private int state;
        private int stopped;
        private readonly Mailbox input = new Mailbox();
        private readonly Mailbox output = new Mailbox();

        public static SafeFileHandle OpenWriterJob()
        {
            SafeFileHandle job = CreateJobObject(IntPtr.Zero, null);
            try
            {
                if (job.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var limits = new JobLimits { Basic = new BasicLimits { Flags = 0x2000 } }; // KILL_ON_JOB_CLOSE
                if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits))))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return job;
            }
            catch { job.Dispose(); throw; }
        }

        public static void BindWriter(SafeFileHandle job, SafeHandle process)
        {
            if (!AssignProcessToJobObject(job, process)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public static string Read(Stream stream)
        {
            var line = new StringBuilder(MaximumLine);
            for (int i = 0; i <= MaximumLine; ++i)
            {
                int b = stream.ReadByte();
                if (b == 10 && line.Length != 0) return line.ToString();
                if (b == -1 && line.Length == 0) return null;
                if (i == MaximumLine || b < 32 || b > 126) throw new InvalidDataException("Invalid custody frame.");
                line.Append((char)b);
            }
            throw new InvalidDataException("Invalid custody frame.");
        }

        public static byte[] Frame(string line)
        {
            if (string.IsNullOrEmpty(line) || line.Length > MaximumLine) throw new InvalidDataException("Invalid custody frame.");
            foreach (char c in line)
                if (c < 32 || c > 126) throw new InvalidDataException("Invalid custody frame.");
            return Encoding.ASCII.GetBytes(line + "\n");
        }

        public static void Write(Stream stream, string line)
        {
            byte[] frame = Frame(line);
            stream.Write(frame, 0, frame.Length);
            stream.Flush();
        }

        public static Task<string> ReadAsync(Stream stream)
        {
            return Task.Factory.StartNew(() => Read(stream), CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private void Lose(int bit)
        {
            int previous;
            do
            {
                previous = Volatile.Read(ref state);
                if ((previous & bit) != 0) return;
            }
            while (Interlocked.CompareExchange(ref state, previous | bit, previous) != previous);
        }

        public int Loss { get { return Volatile.Read(ref state) & LossMask; } }
        public void Reject() { Lose(Invalid); }

        // This records receipt evidence only; this type cannot record or forward a dispatch/start.
        public bool TryObserveAttempt()
        {
            return Interlocked.CompareExchange(ref state, AttemptObserved, 0) == 0;
        }

        public bool TryReceive(out string line) { return input.TryRead(out line); }

        public void Send(string line)
        {
            if (!output.TryWrite(line)) Lose(EgressFull);
        }

        public Task Start(Stream fromProvisioner, Stream toProvisioner, uint provisionerId, long provisionerCreated,
            uint writerId, long writerCreated, string sid)
        {
            SafeFileHandle parent = PilotOfflinePipe.HoldCustodyPeer(provisionerId, provisionerCreated, sid);
            try
            {
                SafeFileHandle writer = PilotOfflinePipe.HoldCustodyPeer(writerId, writerCreated, sid);
                try
                {
                    Task.Factory.StartNew(() =>
                    {
                        using (parent)
                        using (writer)
                        {
                            try
                            {
                                while (Volatile.Read(ref stopped) == 0)
                                {
                                    if (!PilotOfflinePipe.CustodyPeerAlive(parent) || !PilotOfflinePipe.CustodyPeerAlive(writer))
                                    {
                                        Lose(ActorLost);
                                        return;
                                    }
                                    Thread.Sleep(5);
                                }
                            }
                            catch { Lose(ActorLost); }
                        }
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                }
                catch { writer.Dispose(); throw; }
            }
            catch { parent.Dispose(); throw; }

            Task.Factory.StartNew(() =>
            {
                try
                {
                    while (Volatile.Read(ref stopped) == 0)
                    {
                        string line = Read(fromProvisioner);
                        if (line == null) { Lose(InputLost); return; }
                        if (!input.TryWrite(line)) { Lose(IngressFull); return; }
                    }
                }
                catch { Lose(InputLost); }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            return Task.Factory.StartNew(() =>
            {
                try
                {
                    // Sample completion before the read so the last report cannot be missed.
                    while (true)
                    {
                        bool complete = Volatile.Read(ref stopped) != 0;
                        string line;
                        if (output.TryRead(out line)) Write(toProvisioner, line);
                        else if (complete) return;
                        else Thread.Sleep(5);
                    }
                }
                catch { Lose(OutputLost); }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        public static SafeFileHandle HoldProvisioner(uint pid, long created, string sid)
        {
            return PilotOfflinePipe.HoldCustodyPeer(pid, created, sid);
        }

        public static bool IsLive(SafeFileHandle peer) { return PilotOfflinePipe.CustodyPeerAlive(peer); }

        public void Finish() { Volatile.Write(ref stopped, 1); }

        // Only the disposable supervisor uses this, after its decision and bounded report drain.
        // It owns neither journal state nor a child action. A blocked adapter cannot delay this exit.
        public static void EndSupervisor(bool reportDrained)
        {
            if (!TerminateProcess(GetCurrentProcess(), reportDrained ? 0u : 23u))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
