using System;
using System.Threading;

namespace CtsReliability
{
    // The handoff is this live object reference, not its binding values or an anchor receipt.
    public sealed class PilotOfflineAdmission
    {
        private readonly Guid installation;
        private readonly Guid run;
        private readonly Guid attempt;
        private int consumed;

        private PilotOfflineAdmission(Guid installation, Guid run, Guid attempt)
        {
            this.installation = installation;
            this.run = run;
            this.attempt = attempt;
        }

        public enum Outcome { Denied, ActivationRecorded }

        // Binding mismatches do not burn the handoff: only a caller presenting the exact
        // binding may compete to consume it. Denials do not report which check failed.
        // ActivationRecorded is an inert observation, never a launch or release signal.
        public static Outcome Admit(PilotOfflineAdmission handoff, Guid installation, Guid run, Guid attempt)
        {
            if (handoff == null || handoff.installation != installation ||
                handoff.run != run || handoff.attempt != attempt)
                return Outcome.Denied;

            return Interlocked.CompareExchange(ref handoff.consumed, 1, 0) == 0
                ? Outcome.ActivationRecorded : Outcome.Denied;
        }

        // Same-principal logical role separation only. Callers must keep ordinary admission
        // separate from provisioning and must not reprovision failed attempts, even if a
        // new process could reserve pristine bytes. No reflection, plugin, or principal
        // isolation is provided, nor restart, ACL, rollback, or power-loss guarantees.
        public static class FixtureProvisioner
        {
            public static PilotOfflineAdmission ProvisionScratch(string root, string originalFileIdentity,
                Guid installation, Guid run, Guid attempt, PilotOfflineActivationAnchor.Interruption interruption)
            {
                var reservation = PilotOfflineActivationAnchor.ReserveScratch(root, originalFileIdentity,
                    installation, run, attempt, interruption);
                return new PilotOfflineAdmission(reservation.Installation, reservation.Run, reservation.Attempt);
            }
        }
    }
}
