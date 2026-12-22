<#
Purpose:
    Internal, definition-only dot-sourced offline composition library. Joins the
    finite fences, enrolled host admission, guest reservation and original-process
    handle owners into a locally supervised stop/evidence boundary. Dispatch and
    create results are INERT INTENTS, never launch authority or proof of creation.
Preconditions:
    Windows PowerShell 5.1 / .NET Framework 4.8 or PowerShell 7 on Windows.
    Dot-source PilotFiniteFence, PilotCustodyNative, PilotHostAdmissionStore,
    PilotGuestReservation and PilotOriginalProcessHandle first. Factory requires
    explicit OfflineContract, original unused guest enrollment tickets, actual
    borrowed executable custody and an enrolled host store. Default ownership
    policy requires administrator-owned custody; weaker offline policy is explicit.
    Single, non-reentrant caller owns all PowerShell operations. Do not mutate
    returned context/dependencies. No network, VM or traffic binary is required.
Post-conditions:
    Dot-sourcing performs no compilation, I/O or thread start. Factory lazily
    compiles C#5, starts/reserves host admission and starts one no-I/O supervisor.
    Host dispatch consumes admission BEFORE constructing an owned guest guard;
    any partial/unknown use remains occupied. Durable observations stay in the
    existing host journal; no automatic reconciliation, rollback or retry occurs.
    Client dispatch/create decisions atomically reject a published original-server
    exit, even while a previously observed listener witness is still fresh.
    Close bounded-joins supervision, then attempts disposal of EVERY owned guest
    guard and original duplicate handle, aggregating failures. It never stops a
    child or waits for child exit. Executable custody remains borrowed.
    Guard disposal terminalizes its reservation; it is not evidence of child loss
    or exit. A quiescent clean close need not invent child loss. Stop delivery is
    not exit: only retained original-handle observation supplies positive exit.
    All timestamps are absolute local Stopwatch ticks. Same-process offline
    witnesses are site/verifier-bound, not authenticated cross-machine evidence.
    AuthorityModel=CallerSuppliedOfflineContract; anti-rollback covers only local
    crash/journal truncation. Installer/authentication, independently protected
    clocks/guardians, suspended-image section validation and connected
    qualification remain Step 3 debt. Existing live refusals are unchanged.
#>

function Initialize-CtsPilotProductionStopBoundaryType {
    [CmdletBinding()]
    param()
    try {
        $names = @('Boundary','LossReason','ListenerWitness','EvidenceRecord','Snapshot','RoleSnapshot')
        $present = @($names | Where-Object { ("Cts.Pilot.ProductionStop.$_") -as [type] })
        if ($present.Count -eq $names.Count) { return }
        if ($present.Count) { throw [TypeLoadException]::new('Partial production-stop type family.') }
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Cts.Pilot.ProductionStop {
[Flags] public enum LossReason {
    None=0, Explicit=1, LeaseExpired=2, GuestGuardLost=4, CustodyLost=8,
    AdmissionUnavailable=16, EvidenceUnavailable=32, OriginalObservationUnknown=64,
    OwnerFailure=128, Disposed=256
}
public sealed class ListenerWitness {
    public Guid VerifierInstance { get; private set; }
    public string Site { get; private set; }
    public string ServerStartedKey { get; private set; }
    public long ObservedTicks { get; private set; }
    internal ListenerWitness(Guid verifier,string site,string server,long ticks) {
        VerifierInstance=verifier; Site=site; ServerStartedKey=server; ObservedTicks=ticks;
    }
}
public sealed class EvidenceRecord {
    public long LocalSequence { get; internal set; }
    public Guid ObservationId { get; internal set; }
    public string Kind { get; internal set; }
    public string RoleKey { get; internal set; }
    public string StartedKey { get; internal set; }
    public Guid Start { get; internal set; }
    public uint? NativeExitCode { get; internal set; }
    public uint? RequestedExitCode { get; internal set; }
    public string Delivery { get; internal set; }
    public LossReason LossReason { get; internal set; }
    public string EvidenceDigest { get; internal set; }
    public bool Durable { get; internal set; }
    public long? DurableSequence { get; internal set; }
    public string DurableTailHash { get; internal set; }
    internal EvidenceRecord Copy() { return (EvidenceRecord)MemberwiseClone(); }
}
public sealed class RoleSnapshot {
    public string BindingKey { get; internal set; }
    public string StartedKey { get; internal set; }
    public Guid Start { get; internal set; }
    public long LeaseExpiresTicks { get; internal set; }
    public ListenerWitness ListenerWitness { get; internal set; }
    public bool DispatchSpent { get; internal set; }
    public bool GuestConsumeAttempted { get; internal set; }
    public bool CreateIntentSpent { get; internal set; }
    public bool Bound { get; internal set; }
    public bool PositiveExit { get; internal set; }
    public bool StopReserved { get; internal set; }
    public bool StopAttempted { get; internal set; }
    public string Delivery { get; internal set; }
    public uint? ExitCode { get; internal set; }
    public int? NativeError { get; internal set; }
    internal bool StopResultRecorded;
    internal uint? RequestedCode;
    internal int ServerSlot=-1;
    internal string ServerStartedKey;
    internal RoleSnapshot Copy() { return (RoleSnapshot)MemberwiseClone(); }
}
public sealed class Snapshot {
    public Guid VerifierInstance { get; internal set; }
    public long Version { get; internal set; }
    public string AuthorityModel { get { return "CallerSuppliedOfflineContract"; } }
    public string AntiRollbackBoundary { get { return "LocalCrashAndJournalTruncationOnly"; } }
    public string Disposition { get; internal set; }
    public bool LossLatched { get; internal set; }
    public LossReason LossReasons { get; internal set; }
    public bool StopReserved { get; internal set; }
    public int ExpectedCount { get; internal set; }
    public int BoundCount { get; internal set; }
    public int PositiveExitCount { get; internal set; }
    public int PendingEvidenceCount { get; internal set; }
    public long NowTicks { get; internal set; }
    public long Frequency { get { return Stopwatch.Frequency; } }
    public bool SupervisorEnded { get; internal set; }
    internal RoleSnapshot[] RoleValues;
    internal EvidenceRecord[] EvidenceValues;
    public RoleSnapshot[] Roles { get { return (RoleSnapshot[])RoleValues.Clone(); } }
    public EvidenceRecord[] Evidence { get { return (EvidenceRecord[])EvidenceValues.Clone(); } }
}
public sealed class Boundary : IDisposable {
    // Every published Decision and everything reachable from it is immutable.
    sealed class Decision {
        internal long Version, LastNow;
        internal bool Busy, Closed;
        internal LossReason Loss;
        internal RoleSnapshot[] Roles;
        internal EvidenceRecord[] Events;
        internal Decision Copy() {
            Decision n=(Decision)MemberwiseClone(); n.Version++;
            n.Roles=(RoleSnapshot[])Roles.Clone(); n.Events=(EvidenceRecord[])Events.Clone(); return n;
        }
    }
    private Decision state;
    private readonly Guid verifier=Guid.NewGuid();
    private readonly long maximumLease, listenerAge;
    private readonly int poll;
    private readonly Thread supervisor;
    private volatile bool ending, ended;
    public long MaximumLeaseTicks { get { return maximumLease; } }
    public long MaximumListenerAgeTicks { get { return listenerAge; } }
    public static long MillisecondsToTicks(long milliseconds) {
        if(milliseconds<=0) throw new ArgumentOutOfRangeException("milliseconds");
        long ticks=checked(checked(milliseconds/1000*Stopwatch.Frequency)+
            checked(milliseconds%1000*Stopwatch.Frequency)/1000);
        if(ticks<=0) throw new ArgumentOutOfRangeException("milliseconds");
        return ticks;
    }
    public Boundary(string[] roleKeys,long leaseMilliseconds,long maxLeaseMilliseconds,
        long maxListenerAgeMilliseconds,int supervisorPollMilliseconds) {
        if(roleKeys==null || roleKeys.Length<1 || roleKeys.Length>64 ||
            leaseMilliseconds>maxLeaseMilliseconds || supervisorPollMilliseconds<1 ||
            supervisorPollMilliseconds>100 || leaseMilliseconds<4L*supervisorPollMilliseconds)
            throw new ArgumentException("Invalid bounded inventory or timing.");
        long lease=MillisecondsToTicks(leaseMilliseconds);
        maximumLease=MillisecondsToTicks(maxLeaseMilliseconds);
        listenerAge=MillisecondsToTicks(maxListenerAgeMilliseconds); poll=supervisorPollMilliseconds;
        long now=Stopwatch.GetTimestamp(), deadline=checked(now+lease);
        RoleSnapshot[] roles=new RoleSnapshot[roleKeys.Length];
        HashSet<string> unique=new HashSet<string>(StringComparer.Ordinal);
        for(int i=0;i<roles.Length;i++) {
            if(String.IsNullOrEmpty(roleKeys[i]) || !unique.Add(roleKeys[i])) throw new ArgumentException("Invalid role key.");
            roles[i]=new RoleSnapshot { BindingKey=roleKeys[i], LeaseExpiresTicks=deadline, Delivery="NotRequested" };
        }
        state=new Decision { LastNow=now, Roles=roles, Events=new EvidenceRecord[0] };
        supervisor=new Thread(Supervise); supervisor.IsBackground=true;
        supervisor.Name="CtsPilotOfflineStopBoundary"; supervisor.Start();
    }
    private Decision Current() { return Interlocked.CompareExchange(ref state,null,null); }
    private bool Commit(Decision old,Decision next) {
        return Object.ReferenceEquals(Interlocked.CompareExchange(ref state,next,old),old);
    }
    private static string Number(object value) { return Convert.ToString(value,CultureInfo.InvariantCulture); }
    private static string Digest(EvidenceRecord e) {
        string[] fields={ "CtsPilotProductionEvidenceV1",Number(e.LocalSequence),e.ObservationId.ToString("D"),
            e.Kind,e.RoleKey,e.StartedKey,e.Start==Guid.Empty ? "" : e.Start.ToString("D"),Number(e.NativeExitCode),
            Number(e.RequestedExitCode),e.Delivery,Number((int)e.LossReason) };
        StringBuilder text=new StringBuilder();
        foreach(string value in fields) {
            string s=value ?? ""; text.Append(Encoding.UTF8.GetByteCount(s).ToString(CultureInfo.InvariantCulture));
            text.Append(':'); text.Append(s);
        }
        using(SHA256 hash=SHA256.Create()) return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(text.ToString()))).Replace("-","");
    }
    private static void Event(Decision n,string kind,RoleSnapshot role) {
        EvidenceRecord e=new EvidenceRecord { LocalSequence=n.Events.Length+1, ObservationId=Guid.NewGuid(),
            Kind=kind, RoleKey=role==null ? "" : role.BindingKey, StartedKey=role==null ? "" : role.StartedKey,
            Start=role==null ? Guid.Empty : role.Start, NativeExitCode=kind=="PositiveExit" ? role.ExitCode : null,
            RequestedExitCode=role==null ? null : role.RequestedCode, Delivery=role==null ? "" : role.Delivery,
            LossReason=kind=="Loss" ? n.Loss : LossReason.None };
        if(n.Events.Length>=257) throw new InvalidOperationException("Finite evidence capacity exceeded.");
        e.EvidenceDigest=Digest(e);
        Array.Resize(ref n.Events,n.Events.Length+1); n.Events[n.Events.Length-1]=e;
    }
    private static void Loss(Decision n,LossReason reason) {
        bool first=n.Loss==LossReason.None; n.Loss|=reason; if(first) Event(n,"Loss",null);
    }
    private Decision Timed() {
        while(true) {
            Decision old=Current(); long now=Stopwatch.GetTimestamp();
            if(old.Closed) return old;
            LossReason reason=now<old.LastNow ? LossReason.OwnerFailure : LossReason.None;
            foreach(RoleSnapshot r in old.Roles)
                if(!r.PositiveExit && now>=r.LeaseExpiresTicks) reason|=LossReason.LeaseExpired;
            if(reason==LossReason.None || (old.Loss & reason)==reason) return old;
            Decision n=old.Copy(); n.LastNow=Math.Max(now,old.LastNow); Loss(n,reason);
            if(Commit(old,n)) return n;
        }
    }
    private void Supervise() {
        try { while(!ending) { Timed(); Thread.Sleep(poll); } }
        catch { PublishLoss(LossReason.OwnerFailure); }
        finally { ended=true; }
    }
    public bool TryEnterOwner() {
        while(true) { Decision old=Timed(); if(old.Busy || old.Closed) return false;
            Decision n=old.Copy(); n.Busy=true; if(Commit(old,n)) return true; }
    }
    public void ExitOwner() {
        while(true) { Decision old=Current(); if(!old.Busy) return;
            Decision n=old.Copy(); n.Busy=false; if(Commit(old,n)) return; }
    }
    public void PublishLoss(LossReason reason) {
        if(reason==LossReason.None || ((int)reason & ~511)!=0) throw new ArgumentException("Invalid loss reason.");
        while(true) { Decision old=Current(); if((old.Loss & reason)==reason) return;
            Decision n=old.Copy(); Loss(n,reason); if(Commit(old,n)) return; }
    }
    private static bool Slot(Decision d,int slot,string key) {
        return slot>=0 && slot<d.Roles.Length && String.Equals(d.Roles[slot].BindingKey,key,StringComparison.Ordinal);
    }
    private static bool Active(Decision d,int slot,long now) {
        if(d.Closed || d.Loss!=LossReason.None || now<d.LastNow || now>=d.Roles[slot].LeaseExpiresTicks) return false;
        foreach(RoleSnapshot r in d.Roles) if(r.StopReserved) return false;
        return true;
    }
    private static int RunningServer(Decision d,string startedKey) {
        if(String.IsNullOrEmpty(startedKey)) return -1;
        for(int i=0;i<d.Roles.Length;i++) {
            RoleSnapshot r=d.Roles[i];
            if(r.BindingKey.IndexOf("|Server|",StringComparison.Ordinal)>=0 && r.Bound && !r.PositiveExit &&
                String.Equals(r.StartedKey,startedKey,StringComparison.Ordinal)) return i;
        }
        return -1;
    }
    public ListenerWitness ObserveListener(int slot,string serverStartedKey) {
        return ObserveListenerAtSite(slot,serverStartedKey,"HostDispatch");
    }
    public ListenerWitness ObserveListenerAtSite(int slot,string serverStartedKey,string site) {
        if(site!="HostDispatch" && site!="GuestStart") throw new ArgumentException("Invalid witness site.");
        if(String.IsNullOrEmpty(serverStartedKey)) throw new ArgumentException("Missing original server.");
        while(true) {
            Decision old=Timed(); long now=Stopwatch.GetTimestamp();
            if(slot<0 || slot>=old.Roles.Length || !Active(old,slot,now)) return null;
            ListenerWitness witness=new ListenerWitness(verifier,site,serverStartedKey,now);
            Decision n=old.Copy(); n.LastNow=now; n.Roles[slot]=old.Roles[slot].Copy();
            // Guest witnesses are retained by the single owner, never substituted for host witnesses.
            if(site=="HostDispatch") n.Roles[slot].ListenerWitness=witness;
            if(Commit(old,n)) return witness;
        }
    }
    private bool Witness(ListenerWitness w,string server,long now,string site) {
        return w!=null && w.VerifierInstance==verifier && w.Site==site &&
            String.Equals(w.ServerStartedKey,server,StringComparison.Ordinal) &&
            w.ObservedTicks>=0 && now>=w.ObservedTicks && now-w.ObservedTicks<listenerAge;
    }
    public bool ValidateWitness(ListenerWitness w,string server,string site) {
        return Witness(w,server,Stopwatch.GetTimestamp(),site);
    }
    public bool Renew(int slot,string roleKey,long leaseMilliseconds) {
        long ticks=MillisecondsToTicks(leaseMilliseconds), now=Stopwatch.GetTimestamp();
        if(ticks>maximumLease) return false;
        return RenewTo(slot,roleKey,checked(now+ticks));
    }
    public bool RenewTo(int slot,string roleKey,long deadline) {
        while(true) {
            Decision old=Timed(); long now=Stopwatch.GetTimestamp();
            if(!Slot(old,slot,roleKey) || !Active(old,slot,now) ||
                deadline<=old.Roles[slot].LeaseExpiresTicks || deadline<=now || deadline-now>maximumLease) return false;
            Decision n=old.Copy(); n.LastNow=now; n.Roles[slot]=old.Roles[slot].Copy();
            n.Roles[slot].LeaseExpiresTicks=deadline; if(Commit(old,n)) return true;
        }
    }
    public bool RecordDispatch(int slot,string roleKey,Guid start,string serverStartedKey,ListenerWitness witness) {
        if(start==Guid.Empty) return false;
        while(true) {
            Decision old=Timed(); long now=Stopwatch.GetTimestamp();
            int serverSlot=RunningServer(old,serverStartedKey);
            if(!Slot(old,slot,roleKey) || !Active(old,slot,now) || old.Roles[slot].DispatchSpent ||
                (roleKey.IndexOf("|Client|",StringComparison.Ordinal)>=0 ?
                    serverSlot<0 || !Witness(witness,serverStartedKey,now,"HostDispatch") :
                    !String.IsNullOrEmpty(serverStartedKey) || witness!=null)) return false;
            Decision n=old.Copy(); n.LastNow=now; RoleSnapshot r=old.Roles[slot].Copy();
            r.ServerSlot=serverSlot; r.ServerStartedKey=serverStartedKey;
            r.DispatchSpent=true; r.Start=start; n.Roles[slot]=r; if(Commit(old,n)) return true;
        }
    }
    public bool BeginGuestConsume(int slot,string roleKey,Guid start) {
        return IntentTransition(slot,roleKey,start,false);
    }
    public bool RecordCreateIntent(int slot,string roleKey,Guid start) {
        return IntentTransition(slot,roleKey,start,true);
    }
    private bool IntentTransition(int slot,string key,Guid start,bool final) {
        while(true) {
            Decision old=Timed(); long now=Stopwatch.GetTimestamp();
            if(!Slot(old,slot,key) || !Active(old,slot,now)) return false;
            RoleSnapshot r=old.Roles[slot];
            if(!r.DispatchSpent || r.Start!=start || (final ? !r.GuestConsumeAttempted || r.CreateIntentSpent : r.GuestConsumeAttempted)) return false;
            if(final && key.IndexOf("|Client|",StringComparison.Ordinal)>=0 &&
                (r.ServerSlot<0 || RunningServer(old,r.ServerStartedKey)!=r.ServerSlot)) return false;
            Decision n=old.Copy(); n.LastNow=now; r=r.Copy();
            if(final) r.CreateIntentSpent=true; else r.GuestConsumeAttempted=true;
            n.Roles[slot]=r; if(Commit(old,n)) return true;
        }
    }
    public bool RecordBound(int slot,string roleKey,string startedKey) {
        while(true) {
            Decision old=Timed();
            if(!Slot(old,slot,roleKey) || old.Closed || old.Roles[slot].Bound ||
                !old.Roles[slot].GuestConsumeAttempted || String.IsNullOrEmpty(startedKey) ||
                !startedKey.StartsWith(roleKey+"|"+old.Roles[slot].Start.ToString("D")+"|",StringComparison.Ordinal)) return false;
            Decision n=old.Copy(); RoleSnapshot r=old.Roles[slot].Copy();
            r.StartedKey=startedKey; r.Bound=true; n.Roles[slot]=r; Event(n,"ChildBound",r);
            if(Commit(old,n)) return true;
        }
    }
    public bool ReserveStop(int slot,string startedKey,uint exitCode) {
        while(true) {
            Decision old=Timed(); if(old.Closed || slot<0 || slot>=old.Roles.Length) return false;
            RoleSnapshot r=old.Roles[slot];
            if(!r.Bound || r.StartedKey!=startedKey || r.PositiveExit || r.StopReserved) return false;
            Decision n=old.Copy(); r=r.Copy(); r.StopReserved=true; r.Delivery="Unknown"; r.RequestedCode=exitCode;
            n.Roles[slot]=r; Event(n,"StopIntentObserved",r); if(Commit(old,n)) return true;
        }
    }
    public bool RecordStopResult(int slot,string startedKey,bool attempted,string delivery,int? nativeError) {
        if(delivery!="Delivered" && delivery!="Unknown") return false;
        while(true) {
            Decision old=Timed(); if(slot<0 || slot>=old.Roles.Length || old.Closed) return false;
            RoleSnapshot r=old.Roles[slot];
            if(!r.StopReserved || r.StartedKey!=startedKey || r.StopResultRecorded) return false;
            Decision n=old.Copy(); r=r.Copy(); r.StopResultRecorded=true; r.StopAttempted=attempted;
            r.Delivery=delivery; r.NativeError=nativeError; n.Roles[slot]=r;
            if(delivery=="Delivered") Event(n,"StopDeliveryObserved",r);
            if(Commit(old,n)) return true;
        }
    }
    public bool RecordExit(int slot,string startedKey,uint exitCode) {
        while(true) {
            Decision old=Timed(); long now=Stopwatch.GetTimestamp();
            if(old.Closed || slot<0 || slot>=old.Roles.Length) return false;
            RoleSnapshot r=old.Roles[slot];
            if(!r.Bound || r.StartedKey!=startedKey || r.PositiveExit) return false;
            Decision n=old.Copy();
            // Deadline detection and final-exit publication share the SAME CAS.
            if(now<old.LastNow || now>=r.LeaseExpiresTicks) Loss(n,LossReason.LeaseExpired);
            n.LastNow=Math.Max(now,old.LastNow); r=r.Copy(); r.PositiveExit=true; r.ExitCode=exitCode;
            n.Roles[slot]=r; Event(n,"PositiveExit",r); if(Commit(old,n)) return true;
        }
    }
    private static bool Clean(Decision d) {
        if(d.Loss!=LossReason.None) return false;
        foreach(RoleSnapshot r in d.Roles) if(!r.Bound || !r.PositiveExit || r.StopReserved) return false;
        foreach(EvidenceRecord e in d.Events) if(!e.Durable) return false;
        return true;
    }
    public Snapshot Read() {
        Decision d=Timed(); int bound=0,exited=0,pending=0; bool stop=false;
        foreach(RoleSnapshot r in d.Roles) { if(r.Bound) bound++; if(r.PositiveExit) exited++; stop|=r.StopReserved; }
        foreach(EvidenceRecord e in d.Events) if(!e.Durable) pending++;
        return new Snapshot { VerifierInstance=verifier, Version=d.Version, LossLatched=d.Loss!=LossReason.None,
            LossReasons=d.Loss, StopReserved=stop, ExpectedCount=d.Roles.Length, BoundCount=bound,
            PositiveExitCount=exited, PendingEvidenceCount=pending, NowTicks=Stopwatch.GetTimestamp(),
            Disposition=d.Loss!=LossReason.None || stop ? "Blocked" : d.Closed ? "Closed" : Clean(d) ? "CleanCompletion" : "Pending",
            RoleValues=d.Roles, EvidenceValues=d.Events, SupervisorEnded=ended };
    }
    public EvidenceRecord[] ReadEvidence(int maxRecords) {
        if(maxRecords<1 || maxRecords>257) throw new ArgumentOutOfRangeException("maxRecords");
        Decision d=Timed(); List<EvidenceRecord> records=new List<EvidenceRecord>();
        foreach(EvidenceRecord e in d.Events) if(!e.Durable && records.Count<maxRecords) records.Add(e);
        return records.ToArray();
    }
    public bool AcknowledgeEvidence(long localSequence,long durableSequence,string durableTailHash) {
        if(durableSequence<1 || durableTailHash==null ||
            !System.Text.RegularExpressions.Regex.IsMatch(durableTailHash,@"\A[0-9A-F]{64}\z")) return false;
        while(true) {
            Decision old=Current(); int at=checked((int)localSequence-1);
            if(at<0 || at>=old.Events.Length || old.Events[at].Durable) return false;
            for(int i=0;i<at;i++) if(!old.Events[i].Durable) return false;
            Decision n=old.Copy(); EvidenceRecord e=old.Events[at].Copy();
            e.Durable=true; e.DurableSequence=durableSequence; e.DurableTailHash=durableTailHash;
            n.Events[at]=e; if(Commit(old,n)) return true;
        }
    }
    public void Dispose() {
        while(true) {
            Decision old=Timed(); if(old.Closed) break;
            Decision n=old.Copy(); if(!Clean(old)) Loss(n,LossReason.Disposed);
            n.Closed=true; if(Commit(old,n)) break;
        }
        ending=true;
        if(!supervisor.Join(2000)) throw new TimeoutException("PilotProductionSupervisorShutdownUnknown");
    }
}
}
'@
    } catch {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            $_.Exception, 'PilotProductionInteropUnavailable', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
}

function New-CtsPilotProductionError {
    param([string]$Code)
    [Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($Code),
        $Code, [Management.Automation.ErrorCategory]::InvalidOperation, $null)
}

function Copy-CtsPilotProductionMap {
    param([hashtable]$Map)
    $copy = @{}
    foreach ($key in $Map.Keys) {
        $copy[$key] = if ($Map[$key] -is [hashtable]) { Copy-CtsPilotProductionMap $Map[$key] } else { $Map[$key] }
    }
    return $copy
}

function ConvertTo-CtsPilotProductionFiniteBinding {
    param([hashtable]$Binding)
    $fields = @('HostInstallation','GuestInstallation','Run','Attempt','Epoch','Role','Vm','Boot',
        'SpecHash','ExecutableHash','GuardianPin','Reservation')
    if ($Binding.Count -ne $fields.Count) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
    foreach ($key in $fields) {
        if (-not ($Binding.Keys -ccontains $key)) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
    }
    foreach ($key in @('HostInstallation','GuestInstallation','Run','Attempt','Vm','Boot','GuardianPin','Reservation')) {
        $parsed = [guid]::Empty
        if (($Binding[$key] -isnot [guid] -and $Binding[$key] -isnot [string]) -or
            -not [guid]::TryParseExact([string]$Binding[$key],'D',[ref]$parsed) -or $parsed -eq [guid]::Empty) {
            throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
        }
    }
    if (($Binding.Epoch -isnot [long] -and $Binding.Epoch -isnot [int]) -or
        $Binding.Role -isnot [string] -or $Binding.Role -cnotin @('Server','Client') -or
        $Binding.SpecHash -isnot [string] -or $Binding.ExecutableHash -isnot [string]) {
        throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
    }
    $finiteType = 'CtsFiniteBinding' -as [type]
    $finite = [Activator]::CreateInstance($finiteType)
    foreach ($key in $fields) {
        if ($key -notin 'HostInstallation','GuestInstallation') { $finite.$key = $Binding[$key] }
    }
    if (-not $finite.Key() -or [guid]$Binding.HostInstallation -eq [guid]::Empty -or
        [guid]$Binding.GuestInstallation -eq [guid]::Empty) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
    return $finite
}

function Assert-CtsPilotProductionContext {
    param([object]$Boundary, [switch]$Enter, [switch]$AllowClosed)
    if ($null -eq $Boundary -or $Boundary.PSObject.TypeNames[0] -cne 'Cts.Pilot.ProductionStop.Context' -or
        $null -eq $Boundary.Core -or $Boundary.Core.GetType() -ne ('Cts.Pilot.ProductionStop.Boundary' -as [type])) {
        throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
    }
    if ($Enter) {
        if ($Boundary.Closed -and -not $AllowClosed) { throw (New-CtsPilotProductionError 'PilotProductionDisposed') }
        if (-not $Boundary.Core.TryEnterOwner()) { throw (New-CtsPilotProductionError 'PilotProductionOperationBusy') }
    }
}

function Get-CtsPilotProductionRole {
    param([object]$Boundary, [object]$Binding, [switch]$Started)
    $finiteType = 'CtsFiniteBinding' -as [type]
    $startedType = 'CtsFiniteStartedBinding' -as [type]
    $finite = $null
    if ($null -ne $Binding -and $Binding.GetType() -eq $startedType) {
        if (-not $Binding.Key()) { throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch') }
        $finite = $Binding.Binding
    } elseif (-not $Started -and $null -ne $Binding -and $Binding.GetType() -eq $finiteType) { $finite = $Binding }
    elseif (-not $Started -and $Binding -is [hashtable]) { $finite = ConvertTo-CtsPilotProductionFiniteBinding $Binding }
    if ($null -eq $finite -or -not $finite.Key() -or -not $Boundary.RoleMap.ContainsKey($finite.Key())) {
        throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
    }
    $role = $Boundary.RoleMap[$finite.Key()]
    if ($Binding -is [hashtable]) {
        foreach ($key in $role.Binding.Keys) {
            if ([string]$Binding[$key] -cne [string]$role.Binding[$key]) {
                throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
            }
        }
    }
    if ($Started -and ($null -eq $role.Started -or $role.Started.Key() -cne $Binding.Key())) {
        throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
    }
    return $role
}

function New-CtsPilotProductionResult {
    param([object]$Boundary, [string]$Operation, [string]$Outcome, [object]$Role,
        [object]$Intent, [object]$NativeResult, [object]$Evidence)
    $snapshot = $Boundary.Core.Read()
    if ($Operation -eq 'Result') { $Outcome = $snapshot.Disposition; $Evidence = $snapshot.Evidence }
    if ($snapshot.Disposition -eq 'Blocked' -and $Outcome -in 'DispatchIntent','CreateIntent','Renewed','ListenerObserved') {
        $Outcome = 'Blocked'; $Intent = $null
    }
    [pscustomobject]@{
        AuthorityModel = 'CallerSuppliedOfflineContract'; AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
        Operation = $Operation; Outcome = $Outcome; Disposition = $snapshot.Disposition
        LossLatched = $snapshot.LossLatched; StopReserved = $snapshot.StopReserved
        BindingKey = $(if ($null -ne $Role) { $Role.Key } else { $null })
        StartedKey = $(if ($null -ne $Role -and $null -ne $Role.Started) { $Role.Started.Key() } else { $null })
        Intent = $Intent; NativeResult = $NativeResult; Evidence = $Evidence; Snapshot = $snapshot
    }
}

function Get-CtsPilotProductionStoreArguments {
    param([object]$Boundary)
    $arguments = @{
        Enrollment = $Boundary.Enrollment; RequireAdminOwner = $Boundary.RequireAdminOwner
        StrictVolumeRootAcl = $Boundary.StrictVolumeRootAcl
    }
    if ($null -ne $Boundary.Sequence) {
        $arguments.ExpectedMinSequence = [long]$Boundary.Sequence
        $arguments.ExpectedTailHash = $Boundary.TailHash
    }
    return $arguments
}

function Set-CtsPilotProductionAnchor {
    param([object]$Boundary, [hashtable]$Receipt)
    if ($Receipt.Disposition -cne 'Recorded' -or
        [string]$Receipt.StoreId -cne [string]$Boundary.Enrollment.StoreId -or
        [string]$Receipt.HostInstallation -cne [string]$Boundary.Enrollment.HostInstallation -or
        [string]$Receipt.SupervisorPin -cne [string]$Boundary.Enrollment.SupervisorPin -or
        $Receipt.AuthorityModel -cne 'CallerSuppliedOfflineContract' -or
        $Receipt.AntiRollbackBoundary -cne 'LocalCrashAndJournalTruncationOnly' -or
        [string]$Receipt.TailHash -cnotmatch '\A[0-9A-F]{64}\z' -or
        $Receipt.Sequence -isnot [long] -or $Receipt.Sequence -lt 1 -or
        ($null -ne $Boundary.Sequence -and $Receipt.Sequence -ne $Boundary.Sequence + 1)) {
        throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
    }
    $Boundary.Sequence = [long]$Receipt.Sequence
    $Boundary.TailHash = [string]$Receipt.TailHash
}

function Test-CtsPilotProductionGuest {
    param([object]$Boundary, [object]$Role)
    if ($null -eq $Role.Guard) { return $false }
    try {
        $result = $Role.Guard.Tick()
        if ([string]$result.State -in 'Lost','Uncertain','Disposed' -or
            [string]$result.Outcome -in 'Lost','Uncertain','Disposed','Denied') {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
            return $false
        }
        return $true
    } catch {
        $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
        throw
    }
}

function New-CtsPilotProductionIntent {
    param([object]$Role, [guid]$Start, [string]$Kind)
    $intent = [ordered]@{
        Version = 1; IntentId = [guid]::NewGuid(); Kind = $Kind
        Binding = (Copy-CtsPilotProductionMap $Role.Binding); Start = $Start
        AuthorityModel = 'CallerSuppliedOfflineContract'
    }
    if ($Kind -eq 'CreateIntent') { $intent.ExecutableCustodyRechecked = $true }
    return [pscustomobject]$intent
}

function New-CtsPilotProductionStopBoundary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][guid]$Run, [Parameter(Mandatory)][guid]$Attempt,
        [Parameter(Mandatory)][long]$Epoch, [Parameter(Mandatory)][ValidateCount(1,64)][hashtable[]]$Roles,
        [Parameter(Mandatory)][long]$LeaseMilliseconds,
        [Parameter(Mandatory)][long]$MaxLeaseMilliseconds,
        [Parameter(Mandatory)][long]$MaxListenerAgeMilliseconds,
        [Parameter(Mandatory)][int]$SupervisorPollMilliseconds,
        [switch]$OfflineContract, [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl
    )
    if (-not $OfflineContract) { throw (New-CtsPilotProductionError 'PilotProductionOfflineOnly') }
    foreach ($name in @('Initialize-CtsPilotCustodyNative','Initialize-CtsPilotHostAdmissionEngine',
        'Initialize-CtsPilotOriginalProcessHandleType','New-CtsPilotHostLaunchReservation',
        'Use-CtsPilotHostLaunchReservation','Start-CtsPilotHostAdmissionAttempt')) {
        if (-not (Get-Command $name -CommandType Function -ErrorAction SilentlyContinue)) {
            throw (New-CtsPilotProductionError 'PilotProductionPrerequisiteUnavailable')
        }
    }
    foreach ($name in @('Initialize-CtsPilotGuestReservationType','New-CtsPilotGuestReservationGuard',
        'Use-CtsPilotGuestReservationHostDispatchFence')) {
        if (-not (Get-Command $name -CommandType Function -ErrorAction SilentlyContinue)) {
            throw (New-CtsPilotProductionError 'PilotProductionGuestContractUnavailable')
        }
    }
    if ($null -eq ('CtsFiniteBinding' -as [type]) -or $null -eq ('CtsFiniteFence' -as [type]) -or
        $null -eq ('PilotGuestReservationGuard' -as [type])) {
        throw (New-CtsPilotProductionError 'PilotProductionGuestContractUnavailable')
    }
    Initialize-CtsPilotCustodyNative
    Initialize-CtsPilotHostAdmissionEngine
    Initialize-CtsPilotGuestReservationType
    Initialize-CtsPilotOriginalProcessHandleType
    Initialize-CtsPilotProductionStopBoundaryType
    if ($Run -eq [guid]::Empty -or $Attempt -eq [guid]::Empty -or $Epoch -le 0) {
        throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
    }
    $map = @{}; $expected = @(); $inventory = @(); $reservations = @{}; $slots = @{}
    foreach ($entry in $Roles) {
        if ($entry.Count -ne 3 -or -not ($entry.Keys -ccontains 'Binding') -or
            -not ($entry.Keys -ccontains 'GuestEnrollment') -or -not ($entry.Keys -ccontains 'ExecutableCustody') -or
            $entry.Binding -isnot [hashtable]) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
        $finite = ConvertTo-CtsPilotProductionFiniteBinding $entry.Binding
        $binding = @{}
        foreach ($key in $entry.Binding.Keys) {
            $binding[$key] = if ($key -eq 'Epoch') { [long]$entry.Binding[$key] }
                elseif ($key -in 'Role','SpecHash','ExecutableHash') { [string]$entry.Binding[$key] }
                else { ([guid]$entry.Binding[$key]).ToString('D') }
        }
        if ([guid]$binding.Run -ne $Run -or [guid]$binding.Attempt -ne $Attempt -or
            [long]$binding.Epoch -ne $Epoch -or [guid]$binding.HostInstallation -ne [guid]$Enrollment.HostInstallation -or
            $map.ContainsKey($finite.Key()) -or $reservations.ContainsKey([string]$binding.Reservation) -or
            $slots.ContainsKey("$($binding.Role)|$($binding.Vm)")) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
        $ticket = $entry.GuestEnrollment; $custody = $entry.ExecutableCustody
        if ($null -eq $ticket -or $ticket.GetType() -ne ('CtsReliability.PilotGuestReservation.PilotGuestReservationEnrollment' -as [type])) {
            throw (New-CtsPilotProductionError 'PilotProductionGuestContractUnavailable')
        }
        $ticketBinding = $ticket.Binding
        if ($ticketBinding -isnot [hashtable] -or $ticketBinding.Count -ne $binding.Count) {
            throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
        }
        foreach ($key in $binding.Keys) {
            if ([string]$ticketBinding[$key] -cne [string]$binding[$key]) { throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch') }
        }
        if ($null -eq $custody -or $custody.GetType() -ne ('CtsReliability.PilotCustody.FileCustody' -as [type]) -or
            $custody.IsDisposed -or -not $custody.IsExecutable -or $custody.ContentReceipt.Sha256 -cne $binding.ExecutableHash) {
            throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
        }
        $roleExpected = @{}
        foreach ($key in @('Role','Vm','Boot','GuestInstallation','SpecHash','ExecutableHash','GuardianPin')) { $roleExpected[$key] = $binding[$key] }
        $expected += $roleExpected
        $role = [pscustomobject]@{
            Index = $inventory.Count; Key = $finite.Key(); Binding = $binding; Finite = $finite
            GuestEnrollment = $ticket; ExecutableCustody = $custody; Guard = $null; HostFence = $null
            HostUseReceipt = $null; DispatchIntent = $null; CreateIntent = $null; Start = [guid]::Empty
            GuestWitness = $null; HostWitness = $null; OriginalServer = $null
            ConsumeAttempted = $false; Started = $null; Owner = $null
        }
        $map.Add($role.Key,$role); $inventory += $role; $reservations[[string]$binding.Reservation] = $true
        $slots["$($binding.Role)|$($binding.Vm)"] = $true
    }
    $servers = @($inventory | Where-Object { $_.Binding.Role -ceq 'Server' })
    $clients = @($inventory | Where-Object { $_.Binding.Role -ceq 'Client' })
    if ($clients.Count -gt 0 -and $servers.Count -ne 1) {
        throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
    }
    foreach ($client in $clients) {
        if ($client.Binding.Vm -eq $servers[0].Binding.Vm) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
    }
    $context = [pscustomobject]@{
        PSTypeName = 'Cts.Pilot.ProductionStop.Context'; Core = $null
        Enrollment = (Copy-CtsPilotProductionMap $Enrollment); AttemptSession = $null
        Roles = $inventory; RoleMap = $map; Run = $Run; Attempt = $Attempt; Epoch = $Epoch
        RequireAdminOwner = $RequireAdminOwner; StrictVolumeRootAcl = [bool]$StrictVolumeRootAcl
        MaxLeaseMilliseconds = $MaxLeaseMilliseconds; Sequence = $null; TailHash = $null
        OwnedHandles = [Collections.Generic.List[object]]::new($inventory.Count)
        OwnedGuards = [Collections.Generic.List[object]]::new($inventory.Count); EvidencePoisoned = $false; Closed = $false
        CloseErrors = $null
    }
    try {
        $context.Core = [Cts.Pilot.ProductionStop.Boundary]::new([string[]]@($inventory | ForEach-Object Key),
            $LeaseMilliseconds,$MaxLeaseMilliseconds,$MaxListenerAgeMilliseconds,$SupervisorPollMilliseconds)
        $arguments = Get-CtsPilotProductionStoreArguments $context
        $receipt = Start-CtsPilotHostAdmissionAttempt @arguments -Run $Run -Attempt $Attempt -Epoch $Epoch -ExpectedRoles $expected
        $context.AttemptSession = $receipt.AttemptSession
        Set-CtsPilotProductionAnchor $context $receipt
        foreach ($role in $inventory) {
            $arguments = Get-CtsPilotProductionStoreArguments $context
            $receipt = New-CtsPilotHostLaunchReservation @arguments -AttemptSession $context.AttemptSession -Binding $role.Binding
            Set-CtsPilotProductionAnchor $context $receipt
        }
        return $context
    } catch {
        if ($null -ne $context.Core) {
            $context.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::AdmissionUnavailable)
            $primary = $_
            try { $context.Core.Dispose() } catch { $primary.Exception.Data['CleanupFailure'] = $_.Exception }
            throw $primary
        }
        throw
    }
}

function Get-CtsPilotProductionServer {
    param([object]$Boundary, [object]$Role)
    if ($Role.Binding.Role -ceq 'Server') { return $null }
    $server = @($Boundary.Roles | Where-Object { $_.Binding.Role -ceq 'Server' })
    if ($server.Count -ne 1 -or $null -eq $server[0].Started -or $server[0].Binding.Vm -eq $Role.Binding.Vm) {
        throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
    }
    return $server[0].Started
}

function Set-CtsPilotProductionListenerObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding,
        [Parameter(Mandatory)][ValidateSet('HostDispatch','GuestStart')][string]$Site,
        [Parameter(Mandatory)][object]$ListenerBinding)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding
        $server = Get-CtsPilotProductionServer $Boundary $role
        if ($null -eq $server -or $null -eq $ListenerBinding -or
            $ListenerBinding.GetType() -ne ('CtsFiniteStartedBinding' -as [type]) -or
            $ListenerBinding.Key() -cne $server.Key()) { throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch') }
        if ($Site -eq 'GuestStart' -and -not (Test-CtsPilotProductionGuest $Boundary $role)) {
            return New-CtsPilotProductionResult $Boundary ListenerObservation Blocked $role
        }
        $witness = $Boundary.Core.ObserveListenerAtSite($role.Index,$server.Key(),$Site)
        if ($null -eq $witness) { return New-CtsPilotProductionResult $Boundary ListenerObservation Blocked $role }
        if ($Site -eq 'HostDispatch') { $role.HostWitness = $witness } else { $role.GuestWitness = $witness }
        New-CtsPilotProductionResult $Boundary ListenerObservation ListenerObserved $role -NativeResult $witness
    } catch {
        $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure); throw
    } finally { $Boundary.Core.ExitOwner() }
}

function Update-CtsPilotProductionLease {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding,
        [Parameter(Mandatory)][ValidateSet('HostDispatch','GuestStart')][string]$Site,
        [Parameter(Mandatory)][long]$LeaseMilliseconds)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding
        $ok = $false; $native = $null
        if ($Site -eq 'GuestStart') {
            if ($LeaseMilliseconds -ne $Boundary.MaxLeaseMilliseconds) {
                throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
            }
            if (Test-CtsPilotProductionGuest $Boundary $role) {
                $challenge = $role.Guard.IssueRenewalChallenge()
                if ([string]$challenge.Outcome -eq 'RenewalChallengeIssued') {
                    $candidate = [long]$challenge.ChallengeDeadlineTimestamp
                    $native = $role.Guard.AcceptRenewal($role.Binding,[guid]$challenge.Challenge)
                    if ([string]$native.Outcome -eq 'Renewed' -and [long]$native.LeaseDeadlineTimestamp -eq $candidate) {
                        $ok = $Boundary.Core.RenewTo($role.Index,$role.Key,$candidate)
                        if ($ok -and $null -ne $role.HostFence) {
                            $ok = $role.HostFence.Renew($role.Finite,[Diagnostics.Stopwatch]::GetTimestamp(),$candidate)
                        }
                    }
                }
                if (-not $ok) { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost) }
            }
        } else {
            if ($null -ne $role.Guard) {
                # Once claimed, only GuestStart's challenge may extend the mirrored deadline.
                [void](Test-CtsPilotProductionGuest $Boundary $role)
                $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure)
                return New-CtsPilotProductionResult $Boundary Renew Blocked $role
            }
            $ticks = [Cts.Pilot.ProductionStop.Boundary]::MillisecondsToTicks($LeaseMilliseconds)
            $now = [Diagnostics.Stopwatch]::GetTimestamp()
            $deadline = [decimal]$now + [decimal]$ticks
            if ($deadline -gt [long]::MaxValue) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
            $ok = $Boundary.Core.RenewTo($role.Index,$role.Key,[long]$deadline)
            if ($ok -and $null -ne $role.HostFence) { $ok = $role.HostFence.Renew($role.Finite,[Diagnostics.Stopwatch]::GetTimestamp(),[long]$deadline) }
        }
        if (-not $ok) { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::LeaseExpired) }
        New-CtsPilotProductionResult $Boundary Renew $(if ($ok) { 'Renewed' } else { 'Blocked' }) $role -NativeResult $native
    } catch { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure); throw }
    finally { $Boundary.Core.ExitOwner() }
}

function Invoke-CtsPilotProductionHostDispatch {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding,
        [Parameter(Mandatory)][guid]$Start)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding
        if ($Start -eq [guid]::Empty) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
        $snapshot = $Boundary.Core.Read()
        if ($snapshot.LossLatched -or $null -ne $role.HostFence -or $role.Start -ne [guid]::Empty) {
            return New-CtsPilotProductionResult $Boundary HostDispatch Blocked $role
        }
        $server = Get-CtsPilotProductionServer $Boundary $role
        $role.OriginalServer = $server
        $fenceType = 'CtsFiniteFence' -as [type]
        $siteType = 'CtsFiniteSite' -as [type]
        $role.HostFence = [Activator]::CreateInstance($fenceType,[object[]]@(
            [Enum]::Parse($siteType,'HostDispatch'),$role.Finite,$server,
            [Diagnostics.Stopwatch]::GetTimestamp(),[long]$snapshot.Roles[$role.Index].LeaseExpiresTicks,
            [long]$Boundary.Core.MaximumLeaseTicks,[long]$Boundary.Core.MaximumListenerAgeTicks))
        $spend = @{ Fence = $role.HostFence; Binding = $role.Binding; OfflineContract = $true }
        if ($null -ne $server) {
            if (-not $Boundary.Core.ValidateWitness($role.HostWitness,$server.Key(),'HostDispatch')) {
                $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure)
                return New-CtsPilotProductionResult $Boundary HostDispatch Blocked $role
            }
            $spend.OriginalServer = $server; $spend.Listener = $server
            $spend.ListenerObservedTimestamp = [long]$role.HostWitness.ObservedTicks
        }
        $fenced = Use-CtsPilotGuestReservationHostDispatchFence @spend
        if ([string]$fenced.Outcome -ne 'LeaseValid') {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
            return New-CtsPilotProductionResult $Boundary HostDispatch Blocked $role -NativeResult $fenced
        }
        $role.Start = $Start
        $arguments = Get-CtsPilotProductionStoreArguments $Boundary
        $receipt = Use-CtsPilotHostLaunchReservation @arguments -AttemptSession $Boundary.AttemptSession -Binding $role.Binding -Start $Start
        $role.HostUseReceipt = Copy-CtsPilotProductionMap $receipt
        Set-CtsPilotProductionAnchor $Boundary $receipt
        $guardArgs = @{
            Enrollment = $role.GuestEnrollment; HostUseReceipt = $receipt
            LeaseDeadlineTimestamp = [long]$snapshot.Roles[$role.Index].LeaseExpiresTicks
            MaximumLeaseTicks = [long]$Boundary.Core.MaximumLeaseTicks
            MaximumListenerAgeTicks = [long]$Boundary.Core.MaximumListenerAgeTicks; OfflineContract = $true
        }
        if ($null -ne $server) { $guardArgs.OriginalServer = $server }
        $guard = New-CtsPilotGuestReservationGuard @guardArgs
        if ($null -eq $guard -or $guard.GetType() -ne ('PilotGuestReservationGuard' -as [type])) {
            throw (New-CtsPilotProductionError 'PilotProductionGuestContractUnavailable')
        }
        $role.Guard = $guard; $Boundary.OwnedGuards.Add($guard)
        if (-not (Test-CtsPilotProductionGuest $Boundary $role) -or
            -not $Boundary.Core.RecordDispatch($role.Index,$role.Key,$Start,
                $(if ($null -ne $server) { $server.Key() } else { $null }),$role.HostWitness)) {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure)
            return New-CtsPilotProductionResult $Boundary HostDispatch Blocked $role
        }
        $role.DispatchIntent = New-CtsPilotProductionIntent $role $Start DispatchIntent
        New-CtsPilotProductionResult $Boundary HostDispatch DispatchIntent $role -Intent $role.DispatchIntent
    } catch {
        $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::AdmissionUnavailable)
        throw
    } finally { $Boundary.Core.ExitOwner() }
}

function New-CtsPilotProductionCreateIntent {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding,
        [Parameter(Mandatory)][guid]$Start)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding
        if (-not (Test-CtsPilotProductionGuest $Boundary $role) -or $null -eq $role.DispatchIntent -or
            $role.Start -ne $Start -or $role.ConsumeAttempted -or
            -not $Boundary.Core.BeginGuestConsume($role.Index,$role.Key,$Start)) {
            return New-CtsPilotProductionResult $Boundary CreateIntent Blocked $role
        }
        $role.ConsumeAttempted = $true
        $listener = $null; $observed = $null
        if ($null -ne $role.OriginalServer) {
            if (-not $Boundary.Core.ValidateWitness($role.GuestWitness,$role.OriginalServer.Key(),'GuestStart')) {
                $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
                return New-CtsPilotProductionResult $Boundary CreateIntent Blocked $role
            }
            $listener = $role.OriginalServer; $observed = [long]$role.GuestWitness.ObservedTicks
        }
        $native = $role.Guard.ReserveNativeCreateIntent($role.Binding,$role.HostUseReceipt,
            $role.ExecutableCustody,$listener,$observed)
        if ([string]$native.Outcome -ne 'NativeCreateIntentRecorded' -or
            -not $Boundary.Core.RecordCreateIntent($role.Index,$role.Key,$Start)) {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
            return New-CtsPilotProductionResult $Boundary CreateIntent Blocked $role -NativeResult $native
        }
        $role.CreateIntent = New-CtsPilotProductionIntent $role $Start CreateIntent
        New-CtsPilotProductionResult $Boundary CreateIntent CreateIntent $role -Intent $role.CreateIntent -NativeResult $native
    } catch { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost); throw }
    finally { $Boundary.Core.ExitOwner() }
}

function Set-CtsPilotProductionOriginalChild {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding,
        [Parameter(Mandatory)][Runtime.InteropServices.SafeHandle]$OriginalHandle)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        if ($null -eq $Binding -or $Binding.GetType() -ne ('CtsFiniteStartedBinding' -as [type])) {
            throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
        }
        $role = Get-CtsPilotProductionRole $Boundary $Binding
        if ($null -ne $role.Owner -or -not $role.ConsumeAttempted -or $Binding.Start -ne $role.Start) {
            throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
        }
        $owner = New-CtsPilotOriginalProcessHandle -OriginalHandle $OriginalHandle -Binding $Binding -OfflineContract
        $Boundary.OwnedHandles.Add($owner); $role.Owner = $owner
        $startedType = 'CtsFiniteStartedBinding' -as [type]
        $started = [Activator]::CreateInstance($startedType)
        $started.Binding = ConvertTo-CtsPilotProductionFiniteBinding $role.Binding
        $started.Start = $Binding.Start; $started.ChildPin = $Binding.ChildPin; $started.Created = $Binding.Created
        $role.Started = $started
        if (-not $Boundary.Core.RecordBound($role.Index,$role.Key,$started.Key())) {
            throw (New-CtsPilotProductionError 'PilotProductionIdentityMismatch')
        }
        $hostBound = $role.HostFence.BindOriginalChild($started)
        $guestError = $null
        try {
            $guestValid = Test-CtsPilotProductionGuest $Boundary $role
            $guestBound = $role.Guard.BindOriginalChild($started)
            if (-not $guestValid -or -not $hostBound -or [string]$guestBound.Outcome -ne 'OriginalChildBound') {
                $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::GuestGuardLost)
            }
        } catch { $guestError = $_ }
        try { [void](Sync-CtsPilotProductionEvidenceInternal $Boundary 257) }
        catch {
            if ($null -eq $guestError) { throw }
            $guestError.Exception.Data['EvidenceFailure'] = $_.Exception
        }
        if ($null -ne $guestError) { throw $guestError }
        New-CtsPilotProductionResult $Boundary BindOriginalChild Bound $role
    } catch { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure); throw }
    finally { $Boundary.Core.ExitOwner() }
}

function Publish-CtsPilotProductionLoss {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary,
        [Parameter(Mandatory)][ValidateSet('Explicit','LeaseExpired','GuestGuardLost','CustodyLost',
            'AdmissionUnavailable','EvidenceUnavailable','OriginalObservationUnknown','OwnerFailure','Disposed')][string]$Reason)
    Assert-CtsPilotProductionContext $Boundary
    $reasonType = 'Cts.Pilot.ProductionStop.LossReason' -as [type]
    $Boundary.Core.PublishLoss([Enum]::Parse($reasonType,$Reason))
    New-CtsPilotProductionResult $Boundary PublishLoss LossLatched
}

function Sync-CtsPilotProductionEvidenceInternal {
    param([object]$Boundary, [int]$MaxRecords)
    if ($Boundary.EvidencePoisoned) { throw (New-CtsPilotProductionError 'PilotProductionInvalidInput') }
    $recorded = @()
    try {
        foreach ($event in $Boundary.Core.ReadEvidence($MaxRecords)) {
            $role = if ($event.RoleKey) { $Boundary.RoleMap[$event.RoleKey] } else { $null }
            $observation = @{
                Kind = $event.Kind; ObservationId = $event.ObservationId; Run = $Boundary.Run
                Attempt = $Boundary.Attempt; Epoch = $Boundary.Epoch; Reservation = [guid]::Empty
                Start = [guid]::Empty; ChildPin = [guid]::Empty; Created = [long]0
                ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $event.EvidenceDigest
            }
            if ($null -ne $role) {
                $observation.Reservation = [guid]$role.Binding.Reservation; $observation.Start = $role.Start
                $observation.ChildPin = $role.Started.ChildPin; $observation.Created = [long]$role.Started.Created
            }
            if ($event.Kind -eq 'PositiveExit') {
                $observation.ExitCode = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$event.NativeExitCode),0)
                $observation.PositiveExitProof = $true
            }
            $arguments = Get-CtsPilotProductionStoreArguments $Boundary
            $receipt = Add-CtsPilotHostAdmissionObservation @arguments -Observation $observation
            if ($receipt.Kind -cne 'Observe' -or [guid]$receipt.RecordId -ne $event.ObservationId -or
                $receipt.Binding.EvidenceDigest -cne $event.EvidenceDigest) {
                throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
            }
            Set-CtsPilotProductionAnchor $Boundary $receipt
            if (-not $Boundary.Core.AcknowledgeEvidence($event.LocalSequence,[long]$receipt.Sequence,[string]$receipt.TailHash)) {
                throw (New-CtsPilotProductionError 'PilotProductionInvalidInput')
            }
            $recorded += $event.LocalSequence
        }
    } catch {
        $Boundary.EvidencePoisoned = $true
        [Cts.Pilot.HostAdmission.Engine]::Poison([string]$Boundary.Enrollment.StoreId)
        $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::AdmissionUnavailable)
        throw
    }
    return ,@($Boundary.Core.Read().Evidence | Where-Object { $recorded -contains $_.LocalSequence })
}

function Sync-CtsPilotProductionAdmissionEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [ValidateRange(1,257)][int]$MaxRecords = 257)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $evidence = Sync-CtsPilotProductionEvidenceInternal $Boundary $MaxRecords
        New-CtsPilotProductionResult $Boundary SyncEvidence EvidenceRecorded -Evidence $evidence
    } finally { $Boundary.Core.ExitOwner() }
}

function Request-CtsPilotProductionStop {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding, [uint32]$ExitCode = 1)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding -Started
        if (-not $Boundary.Core.ReserveStop($role.Index,$role.Started.Key(),$ExitCode)) {
            $slot = $Boundary.Core.Read().Roles[$role.Index]
            return New-CtsPilotProductionResult $Boundary Stop $(if ($slot.PositiveExit) { 'AlreadyExited' } else { 'AlreadyReserved' }) $role
        }
        if (-not $role.HostFence.ReserveStop($role.Started)) {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure)
            return New-CtsPilotProductionResult $Boundary Stop StopUnknown $role
        }
        # Never put guest Lose/Dispose (which can flush disk) ahead of the stop send.
        [void](Sync-CtsPilotProductionEvidenceInternal $Boundary 257)
        $native = Request-CtsPilotOriginalProcessStop -Handle $role.Owner -Binding $role.Started -ExitCode $ExitCode
        $delivery = if ([string]$native.StopDelivery -eq 'Delivered') { 'Delivered' } else { 'Unknown' }
        if (-not $Boundary.Core.RecordStopResult($role.Index,$role.Started.Key(),[bool]$native.StopAttempted,$delivery,$native.NativeError)) {
            $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure)
        }
        if ($delivery -eq 'Delivered') { [void]$role.HostFence.ObserveDelivery($role.Started) }
        New-CtsPilotProductionResult $Boundary Stop $(if ($delivery -eq 'Delivered') { 'StopDelivered' } else { 'StopUnknown' }) $role -NativeResult $native
    } catch { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OwnerFailure); throw }
    finally { $Boundary.Core.ExitOwner() }
}

function Get-CtsPilotProductionOriginalObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary, [Parameter(Mandatory)][object]$Binding)
    Assert-CtsPilotProductionContext $Boundary -Enter
    try {
        $role = Get-CtsPilotProductionRole $Boundary $Binding -Started
        $native = Get-CtsPilotOriginalProcessObservation -Handle $role.Owner -Binding $role.Started
        $outcome = 'ObservationUnknown'
        if ([string]$native.Outcome -eq 'ObservedExited' -and $native.OriginalExitObserved -and $null -ne $native.ExitCode) {
            [void]$Boundary.Core.RecordExit($role.Index,$role.Started.Key(),[uint32]$native.ExitCode)
            $signed = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$native.ExitCode),0)
            [void]$role.HostFence.ObserveOriginalExit($role.Started,$signed)
            $outcome = 'ObservedExited'
        } elseif ([string]$native.Outcome -eq 'ObservedRunning') { $outcome = 'ObservedRunning' }
        else { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OriginalObservationUnknown) }
        New-CtsPilotProductionResult $Boundary Observe $outcome $role -NativeResult $native
    } catch { $Boundary.Core.PublishLoss([Cts.Pilot.ProductionStop.LossReason]::OriginalObservationUnknown); throw }
    finally { $Boundary.Core.ExitOwner() }
}

function Get-CtsPilotProductionStopBoundaryResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary)
    Assert-CtsPilotProductionContext $Boundary
    New-CtsPilotProductionResult $Boundary Result Pending
}

function Close-CtsPilotProductionStopBoundary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Boundary)
    Assert-CtsPilotProductionContext $Boundary
    if ($Boundary.Closed) {
        if ($null -ne $Boundary.CloseErrors) { throw $Boundary.CloseErrors }
        return New-CtsPilotProductionResult $Boundary Close Closed
    }
    Assert-CtsPilotProductionContext $Boundary -Enter
    $errors = [Collections.Generic.List[Exception]]::new()
    try {
        try { $Boundary.Core.Dispose() } catch { $errors.Add($_.Exception) }
        for ($i = $Boundary.OwnedGuards.Count - 1; $i -ge 0; $i--) {
            try { $Boundary.OwnedGuards[$i].Dispose() } catch { $errors.Add($_.Exception) }
        }
        for ($i = $Boundary.OwnedHandles.Count - 1; $i -ge 0; $i--) {
            try { $Boundary.OwnedHandles[$i].Dispose() } catch { $errors.Add($_.Exception) }
        }
        $Boundary.Closed = $true
    } finally { $Boundary.Core.ExitOwner() }
    if ($errors.Count) {
        $Boundary.CloseErrors = [AggregateException]::new('Production boundary cleanup failed.',$errors.ToArray())
        throw $Boundary.CloseErrors
    }
    New-CtsPilotProductionResult $Boundary Close Closed
}
