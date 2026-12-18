using System;
using System.ComponentModel;
using System.IO;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    public static partial class PilotOfflinePipe
    {
        private const int SessionFrameSize = 112;
        private enum SessionKind : byte { Hello = 1, HelloObserved, DispatchRequest, FinalStartRequest, RequestObserved, End, EndObserved }
        private enum SessionRole : byte { None, Server, Client }

        public sealed class SessionReport
        {
            public bool PeerAuthenticated { get; internal set; }
            public int LastAcceptedSequence { get; internal set; }
            public int RequestsReceived { get; internal set; }
            public int ObservationsSent { get; internal set; }
            public string Result { get; internal set; }
        }

        private static byte[] SessionFrame(byte step, Guid session, Guid store, Guid run, Guid attempt, Guid[] ids)
        {
            var bytes = new byte[SessionFrameSize];
            bytes[0] = 0x43; bytes[1] = 0x54; bytes[2] = 0x50; bytes[3] = 0x46;
            bytes[4] = 2;
            bytes[6] = (byte)(step % 2 == 0 ? 2 : 1);
            bytes[7] = step;
            session.ToByteArray().CopyTo(bytes, 8);
            store.ToByteArray().CopyTo(bytes, 24);
            run.ToByteArray().CopyTo(bytes, 40);
            attempt.ToByteArray().CopyTo(bytes, 56);
            bytes[72] = 1; // Epoch 1, little endian; the remaining reserved bytes must be zero.
            if (step >= 3 && step <= 10)
            {
                int request = (step - 3) / 2;
                bool final = request % 2 != 0;
                bytes[5] = (byte)(step % 2 == 0 ? SessionKind.RequestObserved :
                    final ? SessionKind.FinalStartRequest : SessionKind.DispatchRequest);
                bytes[76] = (byte)(request < 2 ? SessionRole.Server : SessionRole.Client);
                ids[request].ToByteArray().CopyTo(bytes, 80);
                if (final) ids[request - 1].ToByteArray().CopyTo(bytes, 96);
            }
            else
                bytes[5] = (byte)(step == 1 ? SessionKind.Hello : step == 2 ? SessionKind.HelloObserved :
                    step == 11 ? SessionKind.End : SessionKind.EndObserved);
            return bytes;
        }

        private static void ValidateSessionFrame(byte[] actual, byte[] expected)
        {
            // Validate envelope and transcript position before interpreting the run correlations.
            for (int i = 0; i < 5; ++i)
                if (actual[i] != expected[i]) throw new InvalidDataException("Header");
            for (int i = 8; i < 24; ++i)
                if (actual[i] != expected[i]) throw new InvalidDataException("Session");
            if (actual[76] != expected[76]) throw new InvalidDataException("Role");
            if (actual[6] != expected[6]) throw new InvalidDataException("Direction");
            if (actual[7] != expected[7]) throw new InvalidDataException("Sequence");
            if (actual[5] != expected[5]) throw new InvalidDataException("Phase");
            for (int i = 24; i < actual.Length; ++i)
                if (actual[i] != expected[i]) throw new InvalidDataException("Correlation");
        }

        // Fixed test faults are only injected by the requester, after one valid request/observation pair.
        private static byte[] SessionFixtureFault(string fault, byte[] expected, Guid session, Guid store,
            Guid run, Guid attempt, Guid[] ids)
        {
            switch (fault)
            {
                case "WrongSession": expected[8] ^= 1; break;
                case "WrongRole": expected[76] = (byte)SessionRole.Client; break;
                case "WrongDirection": expected[6] = 2; break;
                case "WrongSequence": expected[7] = 7; break;
                case "WrongPhase": expected[5] = (byte)SessionKind.DispatchRequest; break;
                case "WrongStore": expected[24] ^= 1; break;
                case "WrongRun": expected[40] ^= 1; break;
                case "WrongAttempt": expected[56] ^= 1; break;
                case "WrongEpoch": expected[72] = 2; break;
                case "WrongId": expected[80] ^= 1; break;
                case "WrongParent": expected[96] ^= 1; break;
                case "Replay": return SessionFrame(3, session, store, run, attempt, ids);
                case "Short": Array.Resize(ref expected, SessionFrameSize - 1); break;
                case "Oversized": Array.Resize(ref expected, SessionFrameSize + 1); break;
                default: throw new ArgumentException("Unknown session fixture fault.");
            }
            return expected;
        }

        // Called only inside disposable endpoints. This finite transcript carries no launch authority;
        // the launcher supplies all correlations over bootstrap, not from either peer's pipe frames.
        public static SessionReport ExchangeSession(bool server, Guid locator, Guid session, uint peerId,
            long creation, string sid, Guid store, Guid run, Guid attempt, Guid[] correlations, string fault)
        {
            if (locator == Guid.Empty || session == Guid.Empty || peerId == 0 || creation <= 0 ||
                store == Guid.Empty || run == Guid.Empty || attempt == Guid.Empty ||
                correlations == null || correlations.Length != 4 || (server && fault.Length != 0))
                throw new ArgumentException("Invalid session bootstrap.");
            var ids = (Guid[])correlations.Clone();
            for (int i = 0; i < ids.Length; ++i)
                if (ids[i] == Guid.Empty || Array.IndexOf(ids, ids[i]) != i)
                    throw new ArgumentException("Invalid request correlations.");

            var report = new SessionReport { Result = "Incomplete" };
            string name = @"\\.\pipe\cts-pilot-offline-session-" + locator.ToString("N");
            try
            {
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
                        report.PeerAuthenticated = true;
                        for (byte step = 1; step <= 12; ++step)
                        {
                            CheckAlive(peer.DangerousGetHandle());
                            bool write = (step % 2 == 0) == server;
                            byte[] expected = SessionFrame(step, session, store, run, attempt, ids);
                            if (!server && step == 5 && fault.Length != 0)
                            {
                                if (fault == "Disconnect") { report.Result = "InjectedDisconnect"; return report; }
                                if (fault == "Stall")
                                {
                                    System.Threading.Thread.Sleep((int)IoBudget + 500);
                                    report.Result = "InjectedStall";
                                    return report;
                                }
                                expected = SessionFixtureFault(fault, expected, session, store, run, attempt, ids);
                            }
                            byte[] actual = write ? expected : new byte[SessionFrameSize];
                            Transfer(pipe, write ? Io.Write : Io.Read, actual, true);
                            if (!write)
                            {
                                CheckAlive(peer.DangerousGetHandle());
                                ValidateSessionFrame(actual, expected);
                                report.LastAcceptedSequence = step;
                                if (server && step >= 3 && step <= 9) ++report.RequestsReceived;
                            }
                            else if (server && step >= 4 && step <= 10)
                                ++report.ObservationsSent;
                        }
                        if (server)
                        {
                            // Keep the last response readable; reject any message beyond the accepted transcript.
                            try
                            {
                                Transfer(pipe, Io.Read, new byte[SessionFrameSize], true);
                                throw new InvalidDataException("TrailingFrame");
                            }
                            catch (Win32Exception error)
                            {
                                if (error.NativeErrorCode != BrokenPipe) throw;
                            }
                        }
                        report.Result = "Accepted";
                    }
                }
            }
            catch (InvalidDataException error) { report.Result = error.Message; }
            catch (TimeoutException) { report.Result = "Timeout"; }
            catch (Win32Exception error)
            {
                report.Result = error.NativeErrorCode == BrokenPipe ? "Disconnected" :
                    error.NativeErrorCode == 234 ? "Oversized" : "PipeFailure";
            }
            catch (InvalidOperationException) { report.Result = report.PeerAuthenticated ? "SessionFailure" : "PeerOrPipeRejected"; }
            return report;
        }
    }
}
