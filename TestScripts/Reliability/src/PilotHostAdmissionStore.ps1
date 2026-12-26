#Requires -Version 5.1
<#
Purpose:
    Dot-sourced, internal offline host-admission journal library. Enrollment is
    explicit; ordinary opens never create, repair, reset, or adopt a store.
    No function launches, stops, discovers, or communicates with a process/VM.
Preconditions:
    Windows PowerShell 5.1/.NET Framework 4.8 or PowerShell 7 on Windows.
    The caller loads the shared Pilot custody functions before store operations.
    Enrollment requires an existing empty dedicated trusted root. Administrative
    ownership is required by default; the explicitly enrolled offline policy
    may allow an unelevated owner. Original enrollment must be retained by the
    trusted offline caller across runs. Observation evidence/authentication is
    that caller's obligation, not established by this library.
Post-conditions:
    Dot-sourcing defines functions only. Explicit operations retain exclusive
    original-file custody through validation and durable readback, disposing
    all acquired claims in reverse order. Files remain for subsequent runs.
    Exceptions deny admission and emit no success receipt. Missing, partial,
    Pending, corrupt, or replaced state stays blocked without repair, possibly
    permanently. Uncertain writes poison live continuity. Even CleanCompletion
    requires separate reconciliation; no result is a launch permit.
    Hashes/witnesses provide local crash/truncation continuity only, not a MAC,
    privileged singleton, authenticated channel, external rollback anchor, or
    hardware/power-loss guarantee. Coherent privileged rollback is not detected.
#>

function Initialize-CtsPilotHostAdmissionEngine {
    [CmdletBinding()]
    param()
    if ('Cts.Pilot.HostAdmission.Engine' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;

namespace Cts.Pilot.HostAdmission {
public sealed class AdmissionException : Exception {
    public readonly string Code;
    public AdmissionException(string code) : base(code) { Code = code; }
}
public sealed class AttemptSession {
    internal readonly string Store, Attempt;
    internal bool Poisoned;
    internal AttemptSession(string store, string attempt) { Store = store; Attempt = attempt; }
}
public static class Engine {
    public const string Boundary = "LocalCrashAndJournalTruncationOnly";
    public const string Authority = "CallerSuppliedOfflineContract";
    // A Start binds up to 64 complete expected roles, which cannot fit in 4 KiB.
    // Keep the total journal bound at 16 MiB, including genesis.
    const int FrameSize = 32768, FrameCount = 512, WitnessSize = 1024;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly object SessionLock = new object();
    static readonly Dictionary<string, AttemptSession> Sessions = new Dictionary<string, AttemptSession>(StringComparer.Ordinal);
    const string Empty = "00000000-0000-0000-0000-000000000000";
    static readonly string ZeroHash = new string('0',64);
    static void Need(bool condition, string code) { if (!condition) throw new AdmissionException(code); }
    static void Input(bool condition) { Need(condition,"PilotHostAdmissionInvalidInput"); }
    static void StateOK(bool condition) { Need(condition,"PilotHostAdmissionCorruptState"); }
    static Hashtable Map(params object[] entries) {
        Hashtable h = new Hashtable(StringComparer.Ordinal);
        for (int i=0;i<entries.Length;i+=2) h.Add((string)entries[i],entries[i+1]);
        return h;
    }
    static Hashtable Copy(Hashtable h) { return (Hashtable)ReadJson(Json(h)); }
    static void Exact(Hashtable h, string fields) {
        Input(h != null && h.GetType()==typeof(Hashtable));
        string[] names = fields.Split(',');
        Input(h.Count == names.Length);
        foreach (string n in names) {
            bool found=false;
            foreach (object k in h.Keys) if (k is string && String.Equals((string)k,n,StringComparison.Ordinal)) found=true;
            Input(found);
        }
    }
    static string Text(object o, int max) {
        Input(o is string && ((string)o).Length > 0 && ((string)o).Length <= max);
        string s=(string)o;
        foreach(char c in s) Input(c >= 32 && c != 127 && !Char.IsSurrogate(c));
        return s;
    }
    static string GuidText(object o, bool empty) {
        Input(o is Guid || o is string);
        Guid g;
        Input(Guid.TryParseExact(Convert.ToString(o,CultureInfo.InvariantCulture),"D",out g));
        Input(empty || g != Guid.Empty);
        return g.ToString("D");
    }
    static string Hash(object o) {
        string s=Text(o,64); Input(s.Length == 64);
        foreach(char c in s) Input((c>='0' && c<='9') || (c>='A' && c<='F'));
        return s;
    }
    static long Number(object o, long min, long max) {
        Input(o is long || o is int || o is short || o is byte);
        long n=Convert.ToInt64(o,CultureInfo.InvariantCulture); Input(n>=min && n<=max); return n;
    }
    static bool Boolean(object o) { Input(o is bool); return (bool)o; }
    static string Digest(byte[] bytes) {
        using(SHA256 hash=SHA256.Create()) return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-","");
    }
    static Hashtable Labels(Hashtable h) { h.Add("AntiRollbackBoundary",Boundary); h.Add("AuthorityModel",Authority); return h; }
    static void CheckLabels(Hashtable h) {
        Input((string)h["AntiRollbackBoundary"] == Boundary && (string)h["AuthorityModel"] == Authority);
    }
    static Hashtable Receipt(object value, bool file) {
        System.Management.Automation.PSObject wrapped=value as System.Management.Automation.PSObject;
        if(wrapped!=null) value=wrapped.BaseObject;
        Hashtable h=value as Hashtable; Exact(h,file ? "VolumeGuid,DirectoryFileId,FileId" : "VolumeGuid,DirectoryFileId");
        Hashtable r=Map();
        foreach(string k in h.Keys) {
            string v=Text(h[k],256);
            if(k=="VolumeGuid") {
                Guid volume=Guid.Empty;
                Input(v.Length==49 && Guid.TryParseExact(v.Substring(11,36),"D",out volume) &&
                    volume!=Guid.Empty && v==@"\\?\Volume{"+volume.ToString("D")+@"}\");
            } else Input(v == v.ToUpperInvariant());
            r.Add(k,v);
        }
        return r;
    }
    public static Hashtable Enrollment(Hashtable value) {
        Exact(value,"Version,StoreId,HostInstallation,SupervisorPin,TrustedRootPath,RequireAdminOwner,StrictVolumeRootAcl,RootReceipt,EnrollmentReceipt,JournalReceipt,WitnessReceipt,EnrollmentSha256,AntiRollbackBoundary,AuthorityModel");
        CheckLabels(value);
        Hashtable e=Labels(Map("Version",Number(value["Version"],1,1),
            "StoreId",GuidText(value["StoreId"],false),"HostInstallation",GuidText(value["HostInstallation"],false),
            "SupervisorPin",GuidText(value["SupervisorPin"],false),"TrustedRootPath",Text(value["TrustedRootPath"],1024),
            "RequireAdminOwner",Boolean(value["RequireAdminOwner"]),"StrictVolumeRootAcl",Boolean(value["StrictVolumeRootAcl"]),
            "RootReceipt",Receipt(value["RootReceipt"],false),"EnrollmentReceipt",Receipt(value["EnrollmentReceipt"],true),
            "JournalReceipt",Receipt(value["JournalReceipt"],true),"WitnessReceipt",Receipt(value["WitnessReceipt"],true),
            "EnrollmentSha256",Hash(value["EnrollmentSha256"])));
        Input(Path.IsPathRooted((string)e["TrustedRootPath"]));
        Input(String.Equals(Path.GetFullPath((string)e["TrustedRootPath"]).TrimEnd('\\'),(string)e["TrustedRootPath"],StringComparison.Ordinal));
        return e;
    }
    static Hashtable EnrollmentBody(Hashtable e) {
        Hashtable b=Copy(e); b.Remove("EnrollmentReceipt"); b.Remove("EnrollmentSha256"); return b;
    }
    public static Hashtable NewEnrollment(string root, Guid host, Guid supervisor, bool admin, bool strict,
        Hashtable rootReceipt, Hashtable enrollmentReceipt, Hashtable journalReceipt, Hashtable witnessReceipt) {
        Input(host != Guid.Empty && supervisor != Guid.Empty);
        Hashtable e=Labels(Map("Version",1L,"StoreId",Guid.NewGuid().ToString("D"),"HostInstallation",host.ToString("D"),
            "SupervisorPin",supervisor.ToString("D"),"TrustedRootPath",root,"RequireAdminOwner",admin,
            "StrictVolumeRootAcl",strict,"RootReceipt",Receipt(rootReceipt,false),"EnrollmentReceipt",Receipt(enrollmentReceipt,true),
            "JournalReceipt",Receipt(journalReceipt,true),"WitnessReceipt",Receipt(witnessReceipt,true),"EnrollmentSha256",ZeroHash));
        e["EnrollmentSha256"]=Digest(Utf8.GetBytes(Json(EnrollmentBody(e))));
        return Enrollment(e);
    }
    static byte[] ReadAll(FileStream stream, int cap) {
        Need(stream.Length>=0 && stream.Length<=cap,"PilotHostAdmissionCorruptState");
        byte[] bytes=new byte[(int)stream.Length]; stream.Position=0; int done=0;
        while(done<bytes.Length) { int got=stream.Read(bytes,done,bytes.Length-done); StateOK(got>0); done+=got; }
        return bytes;
    }
    static bool EqualBytes(byte[] a, byte[] b) {
        if(a.Length!=b.Length) return false;
        for(int i=0;i<a.Length;i++) if(a[i]!=b[i]) return false;
        return true;
    }
    static void WriteExact(FileStream stream, byte[] bytes, bool append) {
        long offset=append ? stream.Length : 0;
        stream.Position=offset; stream.Write(bytes,0,bytes.Length);
        if(!append) stream.SetLength(bytes.Length);
        stream.Flush(true); stream.Position=offset;
        byte[] read=new byte[bytes.Length]; int done=0;
        while(done<read.Length) { int n=stream.Read(read,done,read.Length-done); Need(n>0,"PilotHostAdmissionUncertainWrite"); done+=n; }
        Need(EqualBytes(bytes,read) && stream.Length == offset+bytes.Length,"PilotHostAdmissionUncertainWrite");
    }
    static byte[] Pack(Hashtable body, int size) {
        byte[] text=Utf8.GetBytes(Json(body)); Input(text.Length<=size-36);
        byte[] bytes=new byte[size]; byte[] len=BitConverter.GetBytes(text.Length);
        Buffer.BlockCopy(len,0,bytes,0,4); Buffer.BlockCopy(text,0,bytes,4,text.Length);
        byte[] hash=HexBytes(Digest(text)); Buffer.BlockCopy(hash,0,bytes,4+text.Length,32); return bytes;
    }
    static byte[] HexBytes(string value) {
        byte[] bytes=new byte[value.Length/2];
        for(int i=0;i<bytes.Length;i++) bytes[i]=Byte.Parse(value.Substring(i*2,2),NumberStyles.HexNumber,CultureInfo.InvariantCulture);
        return bytes;
    }
    static Hashtable Unpack(byte[] bytes, int offset, int size, out string hash) {
        int length=BitConverter.ToInt32(bytes,offset); StateOK(length>0 && length<=size-36);
        byte[] text=new byte[length]; Buffer.BlockCopy(bytes,offset+4,text,0,length);
        hash=Digest(text);
        byte[] actual=new byte[32]; Buffer.BlockCopy(bytes,offset+4+length,actual,0,32);
        StateOK(EqualBytes(actual,HexBytes(hash)));
        for(int i=offset+36+length;i<offset+size;i++) StateOK(bytes[i]==0);
        Hashtable body=ReadJson(Utf8.GetString(text)) as Hashtable; StateOK(body!=null);
        StateOK(Json(body) == Utf8.GetString(text)); return body;
    }
    sealed class Launch {
        internal Hashtable Binding;
        internal string Start=Empty, Child=Empty;
        internal long Created;
        internal bool Exit;
        internal bool PreLaunchAborted;
    }
    sealed class Replay {
        internal Hashtable E, Attempt;
        internal bool Loss, Stop, Clean;
        internal long Sequence=-1;
        internal string Tail=ZeroHash;
        internal readonly List<string> Hashes=new List<string>();
        internal readonly HashSet<string> Runs=new HashSet<string>(StringComparer.Ordinal);
        internal readonly HashSet<string> Attempts=new HashSet<string>(StringComparer.Ordinal);
        internal readonly HashSet<string> Reservations=new HashSet<string>(StringComparer.Ordinal);
        internal readonly HashSet<string> Starts=new HashSet<string>(StringComparer.Ordinal);
        internal readonly HashSet<string> Observations=new HashSet<string>(StringComparer.Ordinal);
        internal readonly HashSet<string> Authorizations=new HashSet<string>(StringComparer.Ordinal);
        internal readonly Dictionary<string,Hashtable> Expected=new Dictionary<string,Hashtable>(StringComparer.Ordinal);
        internal readonly Dictionary<string,Launch> Launches=new Dictionary<string,Launch>(StringComparer.Ordinal);
        internal Replay(Hashtable e) { E=e; }
    }
    static string Slot(Hashtable h) { return (string)h["Role"]+"|"+(string)h["Vm"]; }
    static Hashtable Expected(object value) {
        Hashtable h=value as Hashtable; Exact(h,"Role,Vm,Boot,GuestInstallation,SpecHash,ExecutableHash,GuardianPin");
        string role=Text(h["Role"],6); Input(role=="Server" || role=="Client");
        return Map("Role",role,"Vm",GuidText(h["Vm"],false),"Boot",GuidText(h["Boot"],false),
            "GuestInstallation",GuidText(h["GuestInstallation"],false),"SpecHash",Hash(h["SpecHash"]),
            "ExecutableHash",Hash(h["ExecutableHash"]),"GuardianPin",GuidText(h["GuardianPin"],false));
    }
    static Hashtable StartData(Hashtable h) {
        Exact(h,"Run,Attempt,Epoch,ExpectedRoles");
        IList list=h["ExpectedRoles"] as IList;
        Input(list is Array && ((Array)list).Rank==1 && list.Count>=1 && list.Count<=64);
        List<object> roles=new List<object>(); HashSet<string> slots=new HashSet<string>(StringComparer.Ordinal);
        foreach(object item in list) { Hashtable r=Expected(item); Input(slots.Add(Slot(r))); roles.Add(r); }
        roles.Sort(delegate(object a,object b) { return StringComparer.Ordinal.Compare(Slot((Hashtable)a),Slot((Hashtable)b)); });
        return Map("Run",GuidText(h["Run"],false),"Attempt",GuidText(h["Attempt"],false),
            "Epoch",Number(h["Epoch"],1,Int64.MaxValue),"ExpectedRoles",roles.ToArray());
    }
    static Hashtable Binding(Hashtable h) {
        Exact(h,"HostInstallation,GuestInstallation,Run,Attempt,Epoch,Role,Vm,Boot,SpecHash,ExecutableHash,GuardianPin,Reservation");
        Hashtable role=Expected(Map("Role",h["Role"],"Vm",h["Vm"],"Boot",h["Boot"],"GuestInstallation",h["GuestInstallation"],
            "SpecHash",h["SpecHash"],"ExecutableHash",h["ExecutableHash"],"GuardianPin",h["GuardianPin"]));
        role.Add("HostInstallation",GuidText(h["HostInstallation"],false)); role.Add("Run",GuidText(h["Run"],false));
        role.Add("Attempt",GuidText(h["Attempt"],false)); role.Add("Epoch",Number(h["Epoch"],1,Int64.MaxValue));
        role.Add("Reservation",GuidText(h["Reservation"],false)); return role;
    }
    static bool Same(object a, object b) { return Json(a)==Json(b); }
    static void Correlated(Replay s, Hashtable h) {
        Need(s.Attempt!=null,"PilotHostAdmissionBlocked");
        Need(Same(h["Run"],s.Attempt["Run"]) && Same(h["Attempt"],s.Attempt["Attempt"]) &&
            Same(h["Epoch"],s.Attempt["Epoch"]),"PilotHostAdmissionReplay");
    }
    static Hashtable SlotFromBinding(Hashtable h) {
        return Expected(Map("Role",h["Role"],"Vm",h["Vm"],"Boot",h["Boot"],"GuestInstallation",h["GuestInstallation"],
            "SpecHash",h["SpecHash"],"ExecutableHash",h["ExecutableHash"],"GuardianPin",h["GuardianPin"]));
    }
    static void BindingFits(Replay s, Hashtable h) {
        Correlated(s,h);
        Need(Same(h["HostInstallation"],s.E["HostInstallation"]),"PilotHostAdmissionReplay");
        Hashtable expected;
        Need(s.Expected.TryGetValue(Slot(h),out expected) && Same(expected,SlotFromBinding(h)),"PilotHostAdmissionReplay");
    }
    static Hashtable Observation(Hashtable h) {
        Exact(h,"Kind,ObservationId,Run,Attempt,Epoch,Reservation,Start,ChildPin,Created,ExitCode,PositiveExitProof,EvidenceDigest");
        string kind=Text(h["Kind"],32);
        Input(kind=="ChildBound" || kind=="PositiveExit" || kind=="PreLaunchAborted" || kind=="Loss" || kind=="StopIntentObserved" ||
            kind=="StopDeliveryObserved" || kind=="CleanCompletionObserved");
        object exit=h["ExitCode"] == null ? null : (object)Number(h["ExitCode"],Int32.MinValue,Int32.MaxValue);
        return Map("Kind",kind,"ObservationId",GuidText(h["ObservationId"],false),"Run",GuidText(h["Run"],false),
            "Attempt",GuidText(h["Attempt"],false),"Epoch",Number(h["Epoch"],1,Int64.MaxValue),
            "Reservation",GuidText(h["Reservation"],true),"Start",GuidText(h["Start"],true),"ChildPin",GuidText(h["ChildPin"],true),
            "Created",Number(h["Created"],0,Int64.MaxValue),"ExitCode",exit,"PositiveExitProof",Boolean(h["PositiveExitProof"]),
            "EvidenceDigest",Hash(h["EvidenceDigest"]));
    }
    static bool AllConsumedExited(Replay s) {
        foreach(Launch l in s.Launches.Values) if(l.Start!=Empty && !l.PreLaunchAborted && (l.Child==Empty || !l.Exit)) return false;
        return true;
    }
    static bool Complete(Replay s) {
        if(s.Expected.Count==0 || s.Launches.Count!=s.Expected.Count || s.Loss || s.Stop) return false;
        foreach(Launch l in s.Launches.Values) if(l.Start==Empty || l.PreLaunchAborted || l.Child==Empty || !l.Exit) return false;
        return true;
    }
    static Hashtable Candidate(Replay s) {
        Need(s.Attempt!=null,"PilotHostAdmissionReconciliationDenied");
        List<object> outstanding=new List<object>();
        foreach(string id in SortedKeys(s.Launches)) {
            Launch l=s.Launches[id];
            if(l.Start!=Empty && !l.Exit && !l.PreLaunchAborted) outstanding.Add(Map("Binding",Copy(l.Binding),"Start",l.Start,"ChildPin",l.Child,"Created",l.Created));
        }
        Hashtable digestBody=Map("StoreId",s.E["StoreId"],"Sequence",s.Sequence,"TailHash",s.Tail);
        return Labels(Map("StoreId",s.E["StoreId"],"HostInstallation",s.E["HostInstallation"],"SupervisorPin",s.E["SupervisorPin"],
            "Run",s.Attempt["Run"],"Attempt",s.Attempt["Attempt"],"Epoch",s.Attempt["Epoch"],"FrozenSequence",s.Sequence,
            "FrozenTailHash",s.Tail,"EvidenceDigest",Digest(Utf8.GetBytes(Json(digestBody))),"OutstandingLaunches",outstanding.ToArray(),
            "EligibleForReconciliation",AllConsumedExited(s)));
    }
    static Hashtable Authorization(Hashtable h) {
        Exact(h,"Purpose,AuthorizationId,StoreId,HostInstallation,SupervisorPin,Run,Attempt,Epoch,FrozenSequence,FrozenTailHash,EvidenceDigest");
        Input((string)h["Purpose"]=="ReconcileHostAdmission");
        return Map("Purpose","ReconcileHostAdmission","AuthorizationId",GuidText(h["AuthorizationId"],false),
            "StoreId",GuidText(h["StoreId"],false),"HostInstallation",GuidText(h["HostInstallation"],false),
            "SupervisorPin",GuidText(h["SupervisorPin"],false),"Run",GuidText(h["Run"],false),
            "Attempt",GuidText(h["Attempt"],false),"Epoch",Number(h["Epoch"],1,Int64.MaxValue),
            "FrozenSequence",Number(h["FrozenSequence"],0,Int64.MaxValue),"FrozenTailHash",Hash(h["FrozenTailHash"]),
            "EvidenceDigest",Hash(h["EvidenceDigest"]));
    }
    static Hashtable Normalize(string kind, Hashtable data) {
        if(kind=="Start") return StartData(data);
        if(kind=="Reserve") return Binding(data);
        if(kind=="Use") { Exact(data,"Binding,Start"); return Map("Binding",Binding(data["Binding"] as Hashtable),"Start",GuidText(data["Start"],false)); }
        if(kind=="Observe") return Observation(data);
        if(kind=="Reconcile") return Authorization(data);
        Input(kind=="Genesis"); Exact(data,"EnrollmentSha256"); return Map("EnrollmentSha256",Hash(data["EnrollmentSha256"]));
    }
    static void Apply(Replay s, string kind, Hashtable d) {
        if(kind=="Genesis") { StateOK(s.Sequence==-1 && Same(d["EnrollmentSha256"],s.E["EnrollmentSha256"])); return; }
        StateOK(s.Sequence>=0);
        if(kind=="Start") {
            Need(s.Attempt==null,"PilotHostAdmissionBlocked");
            Need(s.Runs.Add((string)d["Run"]),"PilotHostAdmissionReplay");
            Need(s.Attempts.Add((string)d["Attempt"]),"PilotHostAdmissionReplay");
            s.Attempt=d; s.Expected.Clear(); s.Launches.Clear(); s.Loss=false; s.Stop=false; s.Clean=false;
            foreach(Hashtable expected in (IList)d["ExpectedRoles"]) s.Expected.Add(Slot(expected),expected);
        } else if(kind=="Reserve") {
            BindingFits(s,d); Need(!s.Loss && !s.Clean && !s.Stop,"PilotHostAdmissionBlocked");
            foreach(Launch other in s.Launches.Values) Need(Slot(other.Binding)!=Slot(d),"PilotHostAdmissionReplay");
            Need(!s.Starts.Contains((string)d["Reservation"]) && s.Reservations.Add((string)d["Reservation"]),"PilotHostAdmissionReplay");
            s.Launches.Add((string)d["Reservation"],new Launch { Binding=d });
        } else if(kind=="Use") {
            Hashtable b=(Hashtable)d["Binding"]; BindingFits(s,b);
            Need(!s.Loss && !s.Clean && !s.Stop,"PilotHostAdmissionBlocked");
            Launch l; Need(s.Launches.TryGetValue((string)b["Reservation"],out l) && Same(l.Binding,b) && l.Start==Empty,"PilotHostAdmissionReplay");
            Need(!s.Reservations.Contains((string)d["Start"]) && s.Starts.Add((string)d["Start"]),"PilotHostAdmissionReplay"); l.Start=(string)d["Start"];
        } else if(kind=="Observe") {
            Correlated(s,d); Need(s.Observations.Add((string)d["ObservationId"]),"PilotHostAdmissionReplay");
            string observation=(string)d["Kind"], reservation=(string)d["Reservation"];
            bool global=observation=="Loss" || observation=="CleanCompletionObserved";
            if(global) {
                Input(reservation==Empty && (string)d["Start"]==Empty && (string)d["ChildPin"]==Empty &&
                    (long)d["Created"]==0 && d["ExitCode"]==null && !(bool)d["PositiveExitProof"]);
                if(observation=="Loss") { s.Loss=true; s.Clean=false; }
                else { Need(!s.Clean && Complete(s),"PilotHostAdmissionBlocked"); s.Clean=true; }
            } else {
                Launch l; Need(s.Launches.TryGetValue(reservation,out l) && l.Start!=Empty && l.Start==(string)d["Start"],"PilotHostAdmissionReplay");
                if(observation=="ChildBound") {
                    Input((string)d["ChildPin"]!=Empty && (long)d["Created"]>0 && d["ExitCode"]==null && !(bool)d["PositiveExitProof"]);
                    Need(!l.PreLaunchAborted,"PilotHostAdmissionReplay");
                    Need(l.Child==Empty,"PilotHostAdmissionReplay"); l.Child=(string)d["ChildPin"]; l.Created=(long)d["Created"];
                } else if(observation=="PreLaunchAborted") {
                    Input((string)d["ChildPin"]==Empty && (long)d["Created"]==0 && d["ExitCode"]==null && !(bool)d["PositiveExitProof"]);
                    Need(l.Child==Empty && !l.Exit && !l.PreLaunchAborted,"PilotHostAdmissionReplay");
                    l.PreLaunchAborted=true; s.Stop=true; s.Clean=false;
                } else {
                    Need(l.Child!=Empty && l.Child==(string)d["ChildPin"] && l.Created==(long)d["Created"],"PilotHostAdmissionReplay");
                    if(observation=="PositiveExit") {
                        Input(d["ExitCode"]!=null && (bool)d["PositiveExitProof"]); Need(!l.Exit,"PilotHostAdmissionReplay"); l.Exit=true;
                    } else {
                        Input(d["ExitCode"]==null && !(bool)d["PositiveExitProof"]); s.Stop=true; s.Clean=false;
                    }
                }
            }
        } else if(kind=="Reconcile") {
            Hashtable c=Candidate(s);
            Need((bool)c["EligibleForReconciliation"],"PilotHostAdmissionReconciliationDenied");
            foreach(string k in new string[] {"StoreId","HostInstallation","SupervisorPin","Run","Attempt","Epoch","FrozenSequence","FrozenTailHash","EvidenceDigest"})
                Need(Same(c[k],d[k]),"PilotHostAdmissionReconciliationDenied");
            Need(s.Authorizations.Add((string)d["AuthorizationId"]),"PilotHostAdmissionReplay");
            s.Attempt=null; s.Launches.Clear(); s.Expected.Clear();
        } else StateOK(false);
    }
    static Hashtable Frame(Replay s, string kind, Hashtable data) {
        Need(s.Sequence+1<FrameCount,"PilotHostAdmissionBlocked");
        return Labels(Map("Domain","CtsPilotHostAdmissionJournal","Version",1L,"Sequence",checked(s.Sequence+1),
            "PreviousHash",s.Tail,"Kind",kind,"StoreId",s.E["StoreId"],"HostInstallation",s.E["HostInstallation"],
            "SupervisorPin",s.E["SupervisorPin"],"Data",data));
    }
    static Hashtable Witness(Replay s, bool pending, string mutation) {
        return Labels(Map("Domain","CtsPilotHostAdmissionWitness","Version",1L,"StoreId",s.E["StoreId"],
            "EnrollmentSha256",s.E["EnrollmentSha256"],"State",pending ? "Pending" : "Settled","Sequence",s.Sequence,
            "TailHash",s.Tail,"MutationId",pending ? mutation : Empty,"NextSequence",pending ? checked(s.Sequence+1) : 0L));
    }
    static Replay Read(FileStream enrollment, FileStream journal, FileStream witness, Hashtable e, bool anchor, long sequence, string tail) {
        try {
            byte[] eb=ReadAll(enrollment,16384);
            StateOK(Digest(eb)==(string)e["EnrollmentSha256"] && EqualBytes(eb,Utf8.GetBytes(Json(EnrollmentBody(e)))));
            Replay s=new Replay(e); byte[] bytes=ReadAll(journal,FrameSize*FrameCount);
            StateOK(bytes.Length>=FrameSize && bytes.Length%FrameSize==0);
            for(int offset=0;offset<bytes.Length;offset+=FrameSize) {
                string hash; Hashtable f=Unpack(bytes,offset,FrameSize,out hash);
                Exact(f,"Domain,Version,Sequence,PreviousHash,Kind,StoreId,HostInstallation,SupervisorPin,Data,AntiRollbackBoundary,AuthorityModel");
                CheckLabels(f);
                StateOK((string)f["Domain"]=="CtsPilotHostAdmissionJournal" && Number(f["Version"],1,1)==1 &&
                    Number(f["Sequence"],0,FrameCount-1)==s.Sequence+1 && (string)f["PreviousHash"]==s.Tail);
                foreach(string k in new string[] {"StoreId","HostInstallation","SupervisorPin"}) StateOK(Same(f[k],e[k]));
                string kind=Text(f["Kind"],16); StateOK((s.Sequence==-1)==(kind=="Genesis"));
                Hashtable data=Normalize(kind,f["Data"] as Hashtable); StateOK(Same(data,f["Data"])); Apply(s,kind,data);
                s.Sequence++; s.Tail=hash; s.Hashes.Add(hash);
            }
            byte[] wb=ReadAll(witness,WitnessSize); StateOK(wb.Length==WitnessSize);
            string wh; Hashtable w=Unpack(wb,0,WitnessSize,out wh);
            StateOK(Same(w,Witness(s,false,Empty)));
            if(anchor) Need(sequence>=0 && sequence<=s.Sequence && s.Hashes[(int)sequence]==tail,"PilotHostAdmissionAnchorMismatch");
            return s;
        } catch(AdmissionException ex) {
            if(ex.Code=="PilotHostAdmissionAnchorMismatch") throw;
            throw new AdmissionException("PilotHostAdmissionCorruptState");
        } catch { throw new AdmissionException("PilotHostAdmissionCorruptState"); }
    }
    public static void CheckAnchor(bool enabled, long sequence, string hash) {
        if(enabled) { Input(sequence>=0); Hash(hash); }
    }
    public static void Poison(string store) {
        lock(SessionLock) { AttemptSession session; if(Sessions.TryGetValue(store,out session)) session.Poisoned=true; }
    }
    static void CheckSession(Replay s, object value) {
        AttemptSession candidate=value as AttemptSession, original;
        lock(SessionLock) Need(candidate!=null && Sessions.TryGetValue((string)s.E["StoreId"],out original) &&
            Object.ReferenceEquals(candidate,original) && !candidate.Poisoned && s.Attempt!=null &&
            candidate.Attempt==(string)s.Attempt["Attempt"],"PilotHostAdmissionBlocked");
    }
    static Hashtable Snapshot(Replay s) {
        List<object> launches=new List<object>();
        foreach(string k in SortedKeys(s.Launches)) {
            Launch l=s.Launches[k];
            launches.Add(Map("Binding",Copy(l.Binding),"Start",l.Start,"ChildPin",l.Child,"Created",l.Created,"PositiveExit",l.Exit));
        }
        return Labels(Map("Disposition",s.Attempt==null ? "Idle" : (s.Loss ? "Blocked" : "Occupied"),
            "Reason",s.Attempt==null ? "LocallyUnoccupied" : (s.Loss ? "StickyLoss" : "ReconciliationRequired"),
            "StoreId",s.E["StoreId"],"HostInstallation",s.E["HostInstallation"],"SupervisorPin",s.E["SupervisorPin"],
            "Sequence",s.Sequence,"TailHash",s.Tail,"Attempt",s.Attempt==null ? null : Copy(s.Attempt),
            "Launches",launches.ToArray(),"Loss",s.Loss,"StopObserved",s.Stop,"CleanCompletion",s.Clean && s.Attempt!=null));
    }
    static List<string> SortedKeys<T>(Dictionary<string,T> values) {
        List<string> keys=new List<string>(values.Keys); keys.Sort(StringComparer.Ordinal); return keys;
    }
    public static Hashtable Provision(FileStream enrollment, FileStream journal, FileStream witness, Hashtable e) {
        Input(enrollment.Length==0 && journal.Length==0 && witness.Length==0);
        try {
            WriteExact(enrollment,Utf8.GetBytes(Json(EnrollmentBody(e))),false);
            Replay s=new Replay(e); Hashtable data=Map("EnrollmentSha256",e["EnrollmentSha256"]);
            byte[] frame=Pack(Frame(s,"Genesis",data),FrameSize);
            // Provisioning has no adopt/resume path: any incomplete creation remains blocked.
            WriteExact(witness,Pack(Witness(s,true,Guid.NewGuid().ToString("D")),WitnessSize),false);
            WriteExact(journal,frame,true); string hash; Unpack(frame,0,FrameSize,out hash);
            s.Sequence=0; s.Tail=hash; WriteExact(witness,Pack(Witness(s,false,Empty),WitnessSize),false);
            Read(enrollment,journal,witness,e,false,0,null);
            return Labels(Map("Disposition","EnrolledOffline","Enrollment",Copy(e)));
        } catch { Poison((string)e["StoreId"]); throw new AdmissionException("PilotHostAdmissionUncertainWrite"); }
    }
    public static Hashtable Operate(FileStream enrollment, FileStream journal, FileStream witness, Hashtable e,
        string operation, Hashtable input, object session, bool anchor, long sequence, string tail) {
        CheckAnchor(anchor,sequence,tail);
        Replay s=Read(enrollment,journal,witness,e,anchor,sequence,tail);
        if(operation=="Open") return Snapshot(s);
        if(operation=="Preview") return Candidate(s);
        // Journal integers replay as Int64; caller exit evidence must be Int32.
        if(operation=="Observe" && input!=null && input["ExitCode"]!=null) Input(input["ExitCode"] is int);
        Hashtable d=Normalize(operation,input);
        if(operation=="Reserve" || operation=="Use") CheckSession(s,session);
        Hashtable f=Frame(s,operation,d); byte[] frameBytes=Pack(f,FrameSize);
        // Validate transition before touching either mutable file.
        Hashtable pending=Witness(s,true,Guid.NewGuid().ToString("D")); Apply(s,operation,d);
        try {
            WriteExact(witness,Pack(pending,WitnessSize),false);
            WriteExact(journal,frameBytes,true); string hash; Unpack(frameBytes,0,FrameSize,out hash);
            s.Sequence++; s.Tail=hash;
            WriteExact(witness,Pack(Witness(s,false,Empty),WitnessSize),false);
            Read(enrollment,journal,witness,e,false,0,null);
        } catch { Poison((string)e["StoreId"]); throw new AdmissionException("PilotHostAdmissionUncertainWrite"); }
        string record=operation=="Start" ? (string)d["Attempt"] : operation=="Reserve" ? (string)d["Reservation"] :
            operation=="Use" ? (string)d["Start"] : operation=="Observe" ? (string)d["ObservationId"] : (string)d["AuthorizationId"];
        Hashtable result=Labels(Map("Disposition","Recorded","Kind",operation,"RecordId",record,"StoreId",e["StoreId"],
            "HostInstallation",e["HostInstallation"],"SupervisorPin",e["SupervisorPin"],"Binding",Copy(d),"Sequence",s.Sequence,"TailHash",s.Tail));
        if(operation=="Start") {
            AttemptSession next=new AttemptSession((string)e["StoreId"],(string)d["Attempt"]);
            lock(SessionLock) Sessions[(string)e["StoreId"]]=next;
            result.Add("AttemptSession",next);
        }
        if(operation=="Reconcile") Poison((string)e["StoreId"]);
        return result;
    }
    // Domain JSON is canonical and independent of PowerShell edition serializers.
    static string Json(object value) { StringBuilder b=new StringBuilder(); Encode(b,value,0); return b.ToString(); }
    static void Quoted(StringBuilder b,string value) {
        b.Append('"');
        foreach(char c in value) {
            if(c=='"' || c=='\\') { b.Append('\\'); b.Append(c); }
            else if(c<32 || c>126) { b.Append("\\u"); b.Append(((int)c).ToString("X4",CultureInfo.InvariantCulture)); }
            else b.Append(c);
        }
        b.Append('"');
    }
    static void Encode(StringBuilder b,object value,int depth) {
        Input(depth<=16);
        if(value==null) b.Append("null");
        else if(value is string) Quoted(b,(string)value);
        else if(value is bool) b.Append((bool)value ? "true" : "false");
        else if(value is long || value is int) b.Append(Convert.ToString(value,CultureInfo.InvariantCulture));
        else if(value is Hashtable) {
            Hashtable h=(Hashtable)value; List<string> keys=new List<string>();
            foreach(object k in h.Keys) { Input(k is string); keys.Add((string)k); } keys.Sort(StringComparer.Ordinal);
            b.Append('{'); bool first=true;
            foreach(string k in keys) { if(!first)b.Append(','); first=false; Quoted(b,k); b.Append(':'); Encode(b,h[k],depth+1); }
            b.Append('}');
        } else if(value is IList) {
            b.Append('['); bool first=true;
            foreach(object item in (IList)value) { if(!first)b.Append(','); first=false; Encode(b,item,depth+1); }
            b.Append(']');
        } else Input(false);
    }
    static object ReadJson(string text) { Parser p=new Parser(text); object result=p.Value(0); StateOK(p.At==text.Length); return result; }
    sealed class Parser {
        readonly string Text; internal int At;
        internal Parser(string text) { Text=text; }
        char Take() { StateOK(At<Text.Length); return Text[At++]; }
        internal object Value(int depth) {
            StateOK(depth<=16 && At<Text.Length); char c=Text[At];
            if(c=='"') return String();
            if(c=='{') {
                At++; Hashtable h=Map(); if(At<Text.Length && Text[At]=='}') { At++; return h; }
                while(true) { string key=String(); StateOK(!h.ContainsKey(key) && Take()==':'); h.Add(key,Value(depth+1));
                    c=Take(); if(c=='}') return h; StateOK(c==','); }
            }
            if(c=='[') {
                At++; List<object> a=new List<object>(); if(At<Text.Length && Text[At]==']') { At++; return a.ToArray(); }
                while(true) { StateOK(a.Count<256); a.Add(Value(depth+1)); c=Take(); if(c==']')return a.ToArray(); StateOK(c==','); }
            }
            foreach(string literal in new string[] {"true","false","null"})
                if(At+literal.Length<=Text.Length && System.String.CompareOrdinal(Text,At,literal,0,literal.Length)==0) {
                    At+=literal.Length; return literal=="null" ? null : (object)(literal=="true"); }
            int start=At; if(c=='-') At++;
            while(At<Text.Length && Text[At]>='0' && Text[At]<='9') At++;
            long number=0; StateOK(At>start && Int64.TryParse(Text.Substring(start,At-start),NumberStyles.AllowLeadingSign,CultureInfo.InvariantCulture,out number));
            return number;
        }
        string String() {
            StateOK(Take()=='"'); StringBuilder b=new StringBuilder();
            while(true) {
                char c=Take(); if(c=='"') return b.ToString(); StateOK(c>=32);
                if(c=='\\') {
                    c=Take();
                    if(c=='u') {
                        StateOK(At+4<=Text.Length); ushort n;
                        StateOK(UInt16.TryParse(Text.Substring(At,4),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out n)); At+=4; c=(char)n;
                    } else StateOK(c=='"' || c=='\\');
                }
                b.Append(c); StateOK(b.Length<=32768);
            }
        }
    }
}
}
'@ -ErrorAction Stop
}

function New-CtsPilotHostAdmissionError {
    param([string]$Code)
    [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new($Code), $Code,
        [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
}

function Get-CtsPilotHostAdmissionFailureCode {
    param([System.Exception]$Exception)
    $current = $Exception
    while ($null -ne $current) {
        if ($current.GetType().FullName -eq 'Cts.Pilot.HostAdmission.AdmissionException') { return $current.Code }
        if ($current -is [System.ComponentModel.Win32Exception] -and $current.NativeErrorCode -in 32, 33) { return 'PilotHostAdmissionBusy' }
        if ($current -is [System.IO.IOException] -and ($current.HResult -band 65535) -in 32, 33) { return 'PilotHostAdmissionBusy' }
        $current = $current.InnerException
    }
    return 'PilotHostAdmissionStoreUnavailable'
}

function ConvertTo-CtsPilotHostAdmissionReceipt {
    param([Parameter(Mandatory)]$Custody, [switch]$File)
    $receipt = if ($File) { $Custody.IdentityReceipt } else { $Custody }
    $result = @{
        VolumeGuid = [string]$receipt.VolumeGuid
        DirectoryFileId = ([string]$receipt.DirectoryFileId).ToUpperInvariant()
    }
    if ($File) { $result.FileId = ([string]$receipt.FileId).ToUpperInvariant() }
    return $result
}

function Close-CtsPilotHostAdmissionClaims {
    param([System.Collections.Generic.List[object]]$Claims, [hashtable]$Enrollment)
    $failed = $false
    for ($i = $Claims.Count - 1; $i -ge 0; $i--) {
        try { [void]$Claims[$i].Dispose() } catch { $failed = $true }
    }
    if ($failed) {
        if ($null -ne $Enrollment) { [Cts.Pilot.HostAdmission.Engine]::Poison($Enrollment.StoreId) }
        throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionStoreUnavailable')
    }
}

function Invoke-CtsPilotHostAdmissionOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][string]$Operation,
        [hashtable]$Data,
        [object]$AttemptSession,
        [bool]$RequireAdminOwner = $true,
        [bool]$StrictVolumeRootAcl = $false,
        [bool]$HasAnchor = $false,
        [long]$ExpectedMinSequence = 0,
        [string]$ExpectedTailHash
    )
    $claims = [System.Collections.Generic.List[object]]::new()
    $mutated = $false
    $e = $null
    try {
        Initialize-CtsPilotHostAdmissionEngine
        $e = [Cts.Pilot.HostAdmission.Engine]::Enrollment($Enrollment)
        if (($e.RequireAdminOwner -and -not $RequireAdminOwner) -or ($e.StrictVolumeRootAcl -and -not $StrictVolumeRootAcl)) {
            throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionCustodyMismatch')
        }
        [Cts.Pilot.HostAdmission.Engine]::CheckAnchor($HasAnchor, $ExpectedMinSequence, $ExpectedTailHash)
        Initialize-CtsPilotCustodyNative
        $policy = @{ RequireAdminOwner = [bool]($RequireAdminOwner -or $e.RequireAdminOwner); StrictVolumeRootAcl = [bool]($StrictVolumeRootAcl -or $e.StrictVolumeRootAcl) }
        $root = Open-CtsPilotProtectedDirectory -TrustedRoot $e.TrustedRootPath -DirectoryPath $e.TrustedRootPath @policy
        $claims.Add($root)
        $actual = ConvertTo-CtsPilotHostAdmissionReceipt $root
        if ($actual.VolumeGuid -cne $e.RootReceipt.VolumeGuid -or $actual.DirectoryFileId -cne $e.RootReceipt.DirectoryFileId) {
            throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionCustodyMismatch')
        }
        $leaves = @()
        foreach ($leaf in @(
            @{ Name = 'admission.enrollment'; Receipt = $e.EnrollmentReceipt },
            @{ Name = 'admission.journal'; Receipt = $e.JournalReceipt },
            @{ Name = 'admission.witness'; Receipt = $e.WitnessReceipt }
        )) {
            $claim = Open-CtsPilotProtectedMutableFile -TrustedRoot $e.TrustedRootPath -FilePath (Join-Path $e.TrustedRootPath $leaf.Name) -IdentityReceipt $leaf.Receipt @policy
            $claims.Add($claim)
            $leaves += $claim
        }
        foreach ($claim in $claims) { [void]$claim.VerifyStillPinned() }
        $streams = @($leaves[0].BorrowStream(), $leaves[1].BorrowStream(), $leaves[2].BorrowStream())
        $result = [Cts.Pilot.HostAdmission.Engine]::Operate($streams[0], $streams[1], $streams[2], $e, $Operation, $Data, $AttemptSession, $HasAnchor, $ExpectedMinSequence, $ExpectedTailHash)
        $mutated = $Operation -notin 'Open', 'Preview'
        foreach ($claim in $claims) { [void]$claim.VerifyStillPinned() }
    } catch {
        if ($mutated -and $null -ne $e) { [Cts.Pilot.HostAdmission.Engine]::Poison($e.StoreId) }
        $code = Get-CtsPilotHostAdmissionFailureCode $_.Exception
        if ($_.FullyQualifiedErrorId -like 'PilotHostAdmission*') { $code = ($_.FullyQualifiedErrorId -split ',')[0] }
        $PSCmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionError $code))
    } finally {
        Close-CtsPilotHostAdmissionClaims -Claims $claims -Enrollment $e
    }
    return $result
}

function New-CtsPilotHostAdmissionStoreOffline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Alias('TrustedRoot')][string]$TrustedRootPath,
        [Parameter(Mandatory)][guid]$HostInstallation,
        [Parameter(Mandatory)][guid]$SupervisorPin,
        [bool]$RequireAdminOwner = $true,
        [switch]$StrictVolumeRootAcl
    )
    $claims = [System.Collections.Generic.List[object]]::new()
    $e = $null
    try {
        Initialize-CtsPilotHostAdmissionEngine
        if ($HostInstallation -eq [guid]::Empty -or $SupervisorPin -eq [guid]::Empty -or [string]::IsNullOrWhiteSpace($TrustedRootPath)) {
            throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionInvalidInput')
        }
        $path = [System.IO.Path]::GetFullPath($TrustedRootPath).TrimEnd('\')
        Initialize-CtsPilotCustodyNative
        $policy = @{ RequireAdminOwner = $RequireAdminOwner; StrictVolumeRootAcl = [bool]$StrictVolumeRootAcl }
        $root = Open-CtsPilotProtectedDirectory -TrustedRoot $path -DirectoryPath $path @policy
        $claims.Add($root)
        $enumerator = [System.IO.Directory]::EnumerateFileSystemEntries($path).GetEnumerator()
        try { $nonempty = $enumerator.MoveNext() } finally { if ($enumerator -is [System.IDisposable]) { $enumerator.Dispose() } }
        if ($nonempty) { throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionBlocked') }
        $leaves = @()
        foreach ($name in @('admission.enrollment', 'admission.journal', 'admission.witness')) {
            $claim = New-CtsPilotProtectedMutableFile -TrustedRoot $path -FilePath (Join-Path $path $name) @policy
            $claims.Add($claim)
            $leaves += $claim
        }
        $e = [Cts.Pilot.HostAdmission.Engine]::NewEnrollment(
            $path, $HostInstallation, $SupervisorPin, $RequireAdminOwner, [bool]$StrictVolumeRootAcl,
            (ConvertTo-CtsPilotHostAdmissionReceipt $root),
            (ConvertTo-CtsPilotHostAdmissionReceipt $leaves[0] -File),
            (ConvertTo-CtsPilotHostAdmissionReceipt $leaves[1] -File),
            (ConvertTo-CtsPilotHostAdmissionReceipt $leaves[2] -File))
        foreach ($claim in $claims) { [void]$claim.VerifyStillPinned() }
        $result = [Cts.Pilot.HostAdmission.Engine]::Provision($leaves[0].BorrowStream(), $leaves[1].BorrowStream(), $leaves[2].BorrowStream(), $e)
        foreach ($claim in $claims) { [void]$claim.VerifyStillPinned() }
    } catch {
        if ($null -ne $e) { [Cts.Pilot.HostAdmission.Engine]::Poison($e.StoreId) }
        $code = Get-CtsPilotHostAdmissionFailureCode $_.Exception
        if ($_.FullyQualifiedErrorId -like 'PilotHostAdmission*') { $code = ($_.FullyQualifiedErrorId -split ',')[0] }
        $PSCmdlet.ThrowTerminatingError((New-CtsPilotHostAdmissionError $code))
    } finally {
        Close-CtsPilotHostAdmissionClaims -Claims $claims -Enrollment $e
    }
    return $result
}

function Get-CtsPilotHostAdmissionAnchorArguments {
    param([System.Collections.Generic.IDictionary[string,object]]$Bound)
    $sequence = $Bound.ContainsKey('ExpectedMinSequence')
    $hash = $Bound.ContainsKey('ExpectedTailHash')
    if ($sequence -ne $hash) { throw (New-CtsPilotHostAdmissionError 'PilotHostAdmissionInvalidInput') }
    $result = @{ HasAnchor = $sequence }
    if ($sequence) { $result.ExpectedMinSequence = $Bound['ExpectedMinSequence']; $result.ExpectedTailHash = $Bound['ExpectedTailHash'] }
    return $result
}

function Open-CtsPilotHostAdmissionStore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Open -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function Start-CtsPilotHostAdmissionAttempt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][guid]$Run, [Parameter(Mandatory)][guid]$Attempt,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)][ValidateCount(1,64)][hashtable[]]$ExpectedRoles,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    $data = @{ Run = $Run; Attempt = $Attempt; Epoch = $Epoch; ExpectedRoles = $ExpectedRoles }
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Start -Data $data -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function New-CtsPilotHostLaunchReservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][object]$AttemptSession,
        [Parameter(Mandatory)][hashtable]$Binding,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Reserve -Data $Binding -AttemptSession $AttemptSession -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function Use-CtsPilotHostLaunchReservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][object]$AttemptSession,
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][guid]$Start,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Use -Data @{ Binding = $Binding; Start = $Start } -AttemptSession $AttemptSession -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function Add-CtsPilotHostAdmissionObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][hashtable]$Observation,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Observe -Data $Observation -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function Get-CtsPilotHostAdmissionReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Preview -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}

function Resolve-CtsPilotHostAdmissionReconciliation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Enrollment,
        [Parameter(Mandatory)][hashtable]$Authorization,
        [bool]$RequireAdminOwner = $true, [switch]$StrictVolumeRootAcl,
        [long]$ExpectedMinSequence, [string]$ExpectedTailHash
    )
    $anchor = Get-CtsPilotHostAdmissionAnchorArguments $PSBoundParameters
    Invoke-CtsPilotHostAdmissionOperation -Enrollment $Enrollment -Operation Reconcile -Data $Authorization -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl $StrictVolumeRootAcl @anchor
}
