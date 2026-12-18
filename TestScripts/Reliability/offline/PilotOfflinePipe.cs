using System;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    public static partial class PilotOfflinePipe
    {
        private const uint ClientAccess = 0x00120183; // Synchronize, read control, read/write data and attributes.
        private const uint PeerAccess = 0x00101000; // Synchronize and limited process query.
        private const uint Overlapped = 0x40000000;
        private const uint FirstInstance = 0x00080000, RejectRemote = 8, MessageRead = 2, MessageType = 4;
        private const uint IdentificationQos = 0x00110000; // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION.
        private const uint Pending = 997, Connected = 535, BrokenPipe = 109, WaitTimeout = 258;
        private const uint IoBudget = 10000;
        private const int FrameSize = 24;
        private const int CancelGrace = 250;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Size;
            public IntPtr Descriptor;
            public int Inherit;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Operation
        {
            public IntPtr Internal, InternalHigh;
            public uint Offset, OffsetHigh;
            public IntPtr Event;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateNamedPipe(string name, uint access, uint mode, uint instances,
            uint outSize, uint inSize, uint defaultTimeout, ref SecurityAttributes attributes);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr attributes,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeInfo(SafeFileHandle pipe, out uint flags, IntPtr output,
            IntPtr input, out uint instances);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeHandleState(SafeFileHandle pipe, out uint state, IntPtr instances,
            IntPtr count, IntPtr timeout, IntPtr userName, uint maxUserName);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetNamedPipeHandleState(SafeFileHandle pipe, ref uint mode, IntPtr count, IntPtr timeout);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafeFileHandle pipe, out uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe, out uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetHandleInformation(SafeFileHandle handle, out uint flags);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint information, byte[] descriptor,
            uint capacity, out uint needed);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeFileHandle OpenProcess(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetProcessId(IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit,
            out long kernel, out long user);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(SafeFileHandle token, uint type, IntPtr data,
            uint capacity, out uint needed);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle CreateEvent(IntPtr attributes, bool manualReset, bool initialState, IntPtr name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ConnectNamedPipe(SafeFileHandle pipe, IntPtr operation);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(SafeFileHandle pipe, IntPtr buffer, uint size, IntPtr count, IntPtr operation);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(SafeFileHandle pipe, IntPtr buffer, uint size, IntPtr count, IntPtr operation);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetOverlappedResult(SafeFileHandle pipe, IntPtr operation, out uint count, bool wait);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelIoEx(SafeFileHandle pipe, IntPtr operation);

        private static Win32Exception Win32(string stage, int error)
        {
            return new Win32Exception(error, stage + " failed (Win32 " + error + ").");
        }

        private static void Check(bool success, string stage)
        {
            if (!success) throw Win32(stage, Marshal.GetLastWin32Error());
        }

        private static void CheckPrivate(SafeFileHandle handle)
        {
            uint flags;
            Check(!handle.IsInvalid, "Open handle");
            Check(GetHandleInformation(handle, out flags), "Query handle flags");
            if ((flags & 1) != 0) throw new InvalidOperationException("Inheritable fixture handle.");
        }

        private static string TokenSid(IntPtr process)
        {
            SafeFileHandle token;
            Check(OpenProcessToken(process, 8, out token), "Open primary token for query");
            using (token)
            {
                uint size;
                if (GetTokenInformation(token, 1, IntPtr.Zero, 0, out size) ||
                    Marshal.GetLastWin32Error() != 122 || size < IntPtr.Size || size > 256)
                    throw new InvalidOperationException("Unexpected token user size.");
                IntPtr buffer = Marshal.AllocHGlobal((int)size);
                try
                {
                    Check(GetTokenInformation(token, 1, buffer, size, out size), "Query token user");
                    return new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        private static void CheckAlive(IntPtr process)
        {
            if (WaitForSingleObject(process, 0) != WaitTimeout)
                throw new InvalidOperationException("Fixture peer not live.");
        }

        public static string Pin(IntPtr process, uint expectedId, string sid)
        {
            CheckAlive(process);
            uint id = GetProcessId(process);
            long created, exited, kernel, user;
            Check(GetProcessTimes(process, out created, out exited, out kernel, out user), "Query process creation");
            if (id == 0 || id != expectedId || created <= 0 || TokenSid(process) != sid)
                throw new InvalidOperationException("Fixture process pin mismatch.");
            CheckAlive(process);
            return id.ToString(CultureInfo.InvariantCulture) + "|" + created.ToString(CultureInfo.InvariantCulture);
        }

        private static SafeFileHandle OpenPeer(SafeFileHandle pipe, bool server, uint id, long created, string sid)
        {
            uint reported;
            Check(server ? GetNamedPipeClientProcessId(pipe, out reported) :
                GetNamedPipeServerProcessId(pipe, out reported), "Query kernel pipe peer");
            if (reported != id) throw new InvalidOperationException("Unexpected pipe peer PID.");
            SafeFileHandle process = OpenProcess(PeerAccess, false, id);
            try
            {
                CheckPrivate(process);
                if (Pin(process.DangerousGetHandle(), id, sid) !=
                    id.ToString(CultureInfo.InvariantCulture) + "|" + created.ToString(CultureInfo.InvariantCulture))
                    throw new InvalidOperationException("Unexpected pipe peer creation time.");
                return process;
            }
            catch { process.Dispose(); throw; }
        }

        private static RawSecurityDescriptor Descriptor(string sid)
        {
            var user = new SecurityIdentifier(sid);
            return new RawSecurityDescriptor("O:" + user.Value + "D:P(A;;0x00120183;;;" + user.Value +
                ")(A;;RC;;;OW)"); // Owner Rights removes the owner's implicit WRITE_DAC.
        }

        private static SafeFileHandle MakeServer(string name, string sid)
        {
            RawSecurityDescriptor descriptor = Descriptor(sid);
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            GCHandle pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                var attributes = new SecurityAttributes { Size = Marshal.SizeOf(typeof(SecurityAttributes)),
                    Descriptor = pin.AddrOfPinnedObject() };
                return CreateNamedPipe(name, 3 | Overlapped | FirstInstance,
                    MessageType | MessageRead | RejectRemote, 1, 256, 256, 0, ref attributes);
            }
            finally { pin.Free(); }
        }

        private static void CheckPipe(SafeFileHandle pipe, bool server, string sid)
        {
            CheckPrivate(pipe);
            uint flags, instances, state;
            Check(GetNamedPipeInfo(pipe, out flags, IntPtr.Zero, IntPtr.Zero, out instances), "Query pipe type");
            if (instances != 1 || (flags & 5) != (server ? 5U : 4U))
                throw new InvalidOperationException("Unexpected pipe type, endpoint, or instance limit.");
            if (!server)
            {
                state = MessageRead;
                Check(SetNamedPipeHandleState(pipe, ref state, IntPtr.Zero, IntPtr.Zero), "Set client message-read mode");
            }
            Check(GetNamedPipeHandleState(pipe, out state, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, 0), "Read back pipe mode");
            if ((state & 3) != MessageRead) throw new InvalidOperationException("Unexpected pipe read/wait mode.");

            var bytes = new byte[512];
            uint needed;
            Check(GetKernelObjectSecurity(pipe, 5, bytes, (uint)bytes.Length, out needed), "Read back pipe owner/DACL");
            var actual = new RawSecurityDescriptor(bytes, 0);
            var expected = Descriptor(sid);
            if (!actual.Owner.Equals(expected.Owner) || (actual.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                actual.DiscretionaryAcl == null || actual.DiscretionaryAcl.Count != expected.DiscretionaryAcl.Count)
                throw new InvalidOperationException("Unexpected pipe owner or DACL.");
            for (int i = 0; i < expected.DiscretionaryAcl.Count; ++i)
                if (!actual.DiscretionaryAcl[i].Equals(expected.DiscretionaryAcl[i]))
                    throw new InvalidOperationException("Unexpected pipe DACL entry.");
        }

        private enum Io { Connect, Read, Write }

        private static void Transfer(SafeFileHandle pipe, Io kind, byte[] bytes, bool session = false)
        {
            using (SafeWaitHandle ready = CreateEvent(IntPtr.Zero, true, false, IntPtr.Zero))
            {
                Check(!ready.IsInvalid, "Create overlapped event");
                IntPtr operation = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Operation)));
                GCHandle buffer = default(GCHandle);
                try
                {
                    Marshal.StructureToPtr(new Operation { Event = ready.DangerousGetHandle() }, operation, false);
                    if (bytes != null) buffer = GCHandle.Alloc(bytes, GCHandleType.Pinned);
                    int frameLength = bytes == null ? 0 : bytes.Length;
                    bool done = kind == Io.Connect ? ConnectNamedPipe(pipe, operation) : kind == Io.Read ?
                        ReadFile(pipe, buffer.AddrOfPinnedObject(), (uint)frameLength, IntPtr.Zero, operation) :
                        WriteFile(pipe, buffer.AddrOfPinnedObject(), (uint)frameLength, IntPtr.Zero, operation);
                    int error = done ? 0 : Marshal.GetLastWin32Error();
                    if (kind == Io.Connect && (done || error == Connected)) return;
                    if (!done && error != Pending) throw Win32(kind.ToString(), error);
                    if (!done && WaitForSingleObject(ready.DangerousGetHandle(), IoBudget) != 0)
                    {
                        CancelIoEx(pipe, operation);
                        // Only the disposable endpoint calls this. Never unwind with kernel-owned memory.
                        if (WaitForSingleObject(ready.DangerousGetHandle(), CancelGrace) != 0) Environment.Exit(23);
                        throw new TimeoutException("Fixture " + kind + " did not complete in budget.");
                    }
                    uint count;
                    Check(GetOverlappedResult(pipe, operation, out count, false), kind.ToString());
                    if (kind != Io.Connect && count != frameLength)
                    {
                        if (session) throw new System.IO.InvalidDataException("ShortFrame");
                        throw new InvalidOperationException("Incomplete fixture message.");
                    }
                }
                finally
                {
                    if (buffer.IsAllocated) buffer.Free();
                    Marshal.FreeHGlobal(operation);
                }
            }
        }

        private static void Frame(SafeFileHandle pipe, SafeFileHandle peer, Guid session, byte step, bool write)
        {
            CheckAlive(peer.DangerousGetHandle());
            byte[] expected = { 0x43, 0x54, 0x50, 0x46, 1, step, (byte)(step % 2 == 0 ? 2 : 1), step,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
            session.ToByteArray().CopyTo(expected, 8);
            var frame = write ? expected : new byte[FrameSize];
            Transfer(pipe, write ? Io.Write : Io.Read, frame);
            for (int i = 0; !write && i < FrameSize; ++i)
                if (frame[i] != expected[i]) throw new InvalidOperationException("Unexpected fixture frame.");
        }

        public static void Exchange(bool server, Guid locator, Guid session, uint peerId, long creation, string sid)
        {
            if (locator == Guid.Empty || session == Guid.Empty || peerId == 0 || creation <= 0)
                throw new ArgumentException("Invalid fixture bootstrap.");
            string name = @"\\.\pipe\cts-pilot-offline-" + locator.ToString("N");
            // Existing only, explicit identification QoS; never request GENERIC_WRITE or create-instance access.
            using (SafeFileHandle pipe = server ? MakeServer(name, sid) :
                CreateFile(name, ClientAccess, 0, IntPtr.Zero, 3, Overlapped | IdentificationQos, IntPtr.Zero))
            {
                if (server)
                {
                    CheckPipe(pipe, true, sid);
                    Console.WriteLine("READY");
                    Console.Out.Flush();
                    Transfer(pipe, Io.Connect, null);
                }
                using (SafeFileHandle peer = OpenPeer(pipe, server, peerId, creation, sid))
                {
                    if (!server) CheckPipe(pipe, false, sid);
                    Frame(pipe, peer, session, 1, !server); // Hello
                    Frame(pipe, peer, session, 2, server);  // HelloAccepted
                    Frame(pipe, peer, session, 3, !server); // FixtureRequest
                    Frame(pipe, peer, session, 4, server);  // FixtureAccepted
                    if (server)
                    {
                        // Keep the last response readable; never flush waiting for a peer to drain.
                        try
                        {
                            Transfer(pipe, Io.Read, new byte[FrameSize]);
                            throw new InvalidOperationException("Unexpected data after fixture exchange.");
                        }
                        catch (Win32Exception error)
                        {
                            if (error.NativeErrorCode != BrokenPipe) throw;
                        }
                    }
                }
            }
        }
    }
}
