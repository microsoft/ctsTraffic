#Requires -Version 5.1
<#
Purpose:
    Definition-only, internal dot-sourced offline and connected guest-reservation
    library. Holds original share-zero custody from CLAIMED through disposal
    and records one durable CREATE_INTENT, never a process creation or launch
    capability. Supports offline ticket enrollment
    (New-CtsPilotGuestReservationOffline / New-CtsPilotGuestReservationGuard)
    and cross-process connected provisioning/claiming
    (New-CtsPilotGuestReservationConnected / New-CtsPilotGuestReservationGuardConnected).
Preconditions:
    Windows PowerShell 5.1/.NET Framework 4.8 or PowerShell 7 on Windows;
    PilotCustodyNative.ps1 and PilotFiniteFence.ps1 loaded first. Operations
    lazily compile the helper. Provisioning needs an existing, empty dedicated
    protected root; administrator ownership is the default. For offline mode,
    the trusted caller retains the original opaque ticket and authentic host
    Use receipt. For connected mode, New-CtsPilotGuestReservationConnected
    returns an inert data receipt (no reusable enrollment object) and
    New-CtsPilotGuestReservationGuardConnected requires -ConnectedContract,
    reconstructs an internal single-use enrollment from the pinned directory
    and reservation.pilot-lock custody, and accepts the caller's FileReceipt
    and authentic HostUseReceipt. All deadlines and listener observations use
    the verifier's LOCAL Stopwatch domain. The owner serializes all guard calls
    and disposal.
Post-conditions:
    Dot-sourcing performs no compilation, probing or I/O. Provisioning creates
    only reservation.pilot-lock (8192 bytes); failures never repair/delete it.
    Offline construction consumes its original ticket. Connected guard
    construction enforces a narrowed single-use attempt contract: parameter-type,
    -ConnectedContract, and basic path/binding shape rejections that occur
    before New-CtsPilotProtectedMutableFile (reservation.attempt) occur before
    an attempt begins; once reservation.attempt is exclusively created
    (FILE_CREATE), flushed (Flush($true)), and disposed in TrustedRootPath,
    no retry is possible in that directory even if HostUseReceipt validation,
    Open-CtsPilotProtectedMutableFile (reservation.pilot-lock), or Claim fails
    (any retry hits PilotGuestReservationBlocked). CLAIMED, intent, LOST, and
    reservation.attempt remain on disk; disposal releases owned custody, not
    borrowed executable custody. Uncertainty permanently blocks reuse. DO NOT
    retry, reenroll, recover pristine state, or clear consumed-unbound host
    admission. Guard results carry CallerSuppliedOfflineContract and
    LocalCrashAndJournalTruncationOnly; connected provisioning receipts carry
    ConnectedGuestProvisionedState and LocalCrashAndJournalTruncationOnly: no
    authentication or privileged, same-SID, writable-mapping, coherent-rollback
    or kernel protection is proved. No background work, VM/network operation,
    process creation, stop or inferred exit occurs. Step 3 still needs
    protected service/authenticated transport, conservative suspend/transport
    bounds and native suspended-section checks.
#>

enum PilotGuestReservationState { Claimed; Spent; Lost; Uncertain; Disposed }
enum PilotGuestReservationOutcome {
    Claimed; LeaseValid; RenewalChallengeIssued; Renewed
    NativeCreateIntentRecorded; OriginalChildBound; Lost; Denied; Uncertain; Disposed
}

function Initialize-CtsPilotGuestReservationType {
    [CmdletBinding()]
    param()
    $family = @('Engine', 'PilotGuestReservationEnrollment', 'PilotGuestReservationException')
    $loaded = @($family | Where-Object { ("CtsReliability.PilotGuestReservation.$_" -as [type]) })
    if ($loaded.Count -eq $family.Count) { return }
    if ($loaded.Count -ne 0 -or [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInteropUnavailable')
    }
    $source = @'
using System;
using System.IO;
using System.Text;
using System.Collections;
using System.Globalization;
using System.Security.Cryptography;
using System.Threading;

namespace CtsReliability.PilotGuestReservation {
public sealed class PilotGuestReservationException : IOException {
    public string Code { get; private set; }
    public PilotGuestReservationException(string code, Exception inner) : base(code,inner) { Code=code; }
}
public sealed class PilotGuestReservationEnrollment {
    internal readonly string Root;
    internal readonly Hashtable Tuple, DirectoryIdentity, FileIdentity;
    internal readonly bool Admin, Strict;
    internal int Attempted;
    internal PilotGuestReservationEnrollment(string root, Hashtable binding, Hashtable directory,
        Hashtable file, bool admin, bool strict) {
        Root=root; Tuple=binding; DirectoryIdentity=directory; FileIdentity=file; Admin=admin; Strict=strict;
    }
    public int Version { get { return 1; } }
    public string TrustedRootPath { get { return Root; } }
    public Hashtable Binding { get { return (Hashtable)Tuple.Clone(); } }
    public Hashtable RootReceipt { get { return (Hashtable)DirectoryIdentity.Clone(); } }
    public Hashtable FileReceipt { get { return (Hashtable)FileIdentity.Clone(); } }
    public bool RequireAdminOwner { get { return Admin; } }
    public bool StrictVolumeRootAcl { get { return Strict; } }
    public string AuthorityModel { get { return Engine.Authority; } }
    public string AntiRollbackBoundary { get { return Engine.Boundary; } }
}
public static class Engine {
    public const string Authority="CallerSuppliedOfflineContract", Boundary="LocalCrashAndJournalTruncationOnly";
    const int Slot=2048, Total=8192;
    const string Domain="CtsPilotGuestReservation/V1";
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
    static readonly string[] Names="HostInstallation,GuestInstallation,Run,Attempt,Epoch,Role,Vm,Boot,SpecHash,ExecutableHash,GuardianPin,Reservation".Split(',');
    static readonly string[] Reasons="LeaseExpired,ClockUncertain,ClockRegressed,IdentityMismatch,HostReceiptMismatch,ListenerMismatch,ListenerStale,CustodyLost,AlreadySpent,AlreadyBound,RenewalPending,RenewalRejected,CallerLost,Disposed,UncertainWrite".Split(',');
    static void Need(bool ok,string code) { if(!ok) throw new PilotGuestReservationException(code,null); }
    static void Input(bool ok) { Need(ok,"PilotGuestReservationInvalidInput"); }
    static void State(bool ok) { Need(ok,"PilotGuestReservationCorruptState"); }
    static Hashtable Map() { return new Hashtable(StringComparer.Ordinal); }
    static string Text(object o,int max) {
        Input(o is string); string s=(string)o; Input(s.Length<=max);
        foreach(char c in s) Input(c>=32 && c!=127 && !Char.IsSurrogate(c));
        return s;
    }
    static void Exact(Hashtable h,string[] names) {
        Input(h!=null && h.GetType()==typeof(Hashtable) && h.Count==names.Length);
        foreach(string name in names) {
            bool found=false; foreach(object k in h.Keys) if(k is string && (string)k==name) found=true;
            Input(found);
        }
    }
    static string GuidValue(object o) {
        Input(o is Guid || o is string); Guid g;
        Input(Guid.TryParseExact(Convert.ToString(o,CultureInfo.InvariantCulture),"D",out g) && g!=Guid.Empty);
        return g.ToString("D");
    }
    static long Positive(object o) {
        Input(o is long || o is int || o is short || o is byte);
        long n=Convert.ToInt64(o,CultureInfo.InvariantCulture); Input(n>0); return n;
    }
    static string Hash(object o) {
        string s=Text(o,64); Input(s.Length==64);
        foreach(char c in s) Input((c>='0' && c<='9') || (c>='A' && c<='F')); return s;
    }
    public static bool IsReason(string reason) { return Array.IndexOf(Reasons,reason)>=0; }
    public static Hashtable Binding(Hashtable h) {
        Exact(h,Names); Hashtable b=Map();
        foreach(string n in Names) {
            if(n=="Epoch") b.Add(n,Positive(h[n]));
            else if(n=="Role") { string role=Text(h[n],6); Input(role=="Server" || role=="Client"); b.Add(n,role); }
            else if(n=="SpecHash" || n=="ExecutableHash") b.Add(n,Hash(h[n]));
            else b.Add(n,GuidValue(h[n]));
        }
        return b;
    }
    static string[] Tuple(Hashtable b) {
        string[] fields=new string[Names.Length];
        for(int i=0;i<fields.Length;i++) fields[i]=Convert.ToString(b[Names[i]],CultureInfo.InvariantCulture);
        return fields;
    }
    public static bool SameBinding(Hashtable a,Hashtable b) {
        string[] x=Tuple(Binding(a)), y=Tuple(Binding(b));
        for(int i=0;i<x.Length;i++) if(x[i]!=y[i]) return false; return true;
    }
    public static Hashtable HostReceipt(Hashtable h,Hashtable binding) {
        Exact(h,"Disposition,Kind,RecordId,StoreId,HostInstallation,SupervisorPin,Binding,Sequence,TailHash,AntiRollbackBoundary,AuthorityModel".Split(','));
        Input(h["Disposition"] is string && (string)h["Disposition"]=="Recorded" &&
            h["Kind"] is string && (string)h["Kind"]=="Use" &&
            h["AuthorityModel"] is string && (string)h["AuthorityModel"]==Authority &&
            h["AntiRollbackBoundary"] is string && (string)h["AntiRollbackBoundary"]==Boundary);
        Hashtable nested=h["Binding"] as Hashtable;
        Exact(nested,new string[]{"Binding","Start"});
        Hashtable b=Binding(nested["Binding"] as Hashtable);
        Input(SameBinding(b,binding) && GuidValue(h["HostInstallation"])==(string)b["HostInstallation"]);
        string start=GuidValue(nested["Start"]); Input(GuidValue(h["RecordId"])==start);
        Hashtable r=Map();
        r.Add("Disposition","Recorded"); r.Add("Kind","Use"); r.Add("RecordId",start);
        r.Add("StoreId",GuidValue(h["StoreId"])); r.Add("HostInstallation",b["HostInstallation"]);
        r.Add("SupervisorPin",GuidValue(h["SupervisorPin"])); r.Add("Sequence",Positive(h["Sequence"]));
        r.Add("TailHash",Hash(h["TailHash"])); r.Add("AuthorityModel",Authority); r.Add("AntiRollbackBoundary",Boundary);
        Hashtable data=Map(); data.Add("Binding",b); data.Add("Start",start); r.Add("Binding",data); return r;
    }
    public static string ReceiptKey(Hashtable h,Hashtable binding) {
        Hashtable r=HostReceipt(h,binding);
        return String.Join("|",new string[]{(string)r["RecordId"],(string)r["StoreId"],(string)r["SupervisorPin"],
            Convert.ToString(r["Sequence"],CultureInfo.InvariantCulture),(string)r["TailHash"]});
    }
    static Hashtable Identity(Hashtable h,bool file) {
        string[] names=file ? new string[]{"VolumeGuid","DirectoryFileId","FileId"} : new string[]{"VolumeGuid","DirectoryFileId"};
        Exact(h,names); Hashtable r=Map();
        foreach(string name in names) { string v=Text(h[name],256); Input(v.Length>0); r.Add(name,v); }
        return r;
    }
    public static void ValidateRootPath(string root) {
        Text(root,1024);
        string full;
        try { Input(!String.IsNullOrEmpty(root) && Path.IsPathRooted(root)); full=Path.GetFullPath(root).TrimEnd('\\'); }
        catch(PilotGuestReservationException) { throw; }
        catch { Input(false); return; }
        Input(root==full);
    }
    static PilotGuestReservationEnrollment NewEnrollment(string root,Hashtable binding,
        Hashtable directory,Hashtable file,bool admin,bool strict) {
        ValidateRootPath(root);
        Hashtable d=Identity(directory,false), f=Identity(file,true);
        Input((string)d["VolumeGuid"]==(string)f["VolumeGuid"] &&
            (string)d["DirectoryFileId"]==(string)f["DirectoryFileId"]);
        return new PilotGuestReservationEnrollment(root,Binding(binding),d,f,admin,strict);
    }
    public static string EnrollmentDigest(PilotGuestReservationEnrollment e) {
        Need(e!=null,"PilotGuestReservationInvalidEnrollment");
        return BitConverter.ToString(Digest(Pack(0,Genesis(e)))).Replace("-","");
    }
    public static PilotGuestReservationEnrollment Consume(object value) {
        Need(value!=null && value.GetType()==typeof(PilotGuestReservationEnrollment),"PilotGuestReservationInvalidEnrollment");
        PilotGuestReservationEnrollment e=(PilotGuestReservationEnrollment)value;
        Need(Interlocked.Exchange(ref e.Attempted,1)==0,"PilotGuestReservationEnrollmentSpent"); return e;
    }
    static bool Equal(byte[] a,byte[] b) {
        if(a.Length!=b.Length) return false;
        for(int i=0;i<a.Length;i++) if(a[i]!=b[i]) return false; return true;
    }
    static byte[] Digest(byte[] bytes) { using(SHA256 sha=SHA256.Create()) return sha.ComputeHash(bytes); }
    static byte[] Pack(int index,string[] fields) {
        byte[] body;
        using(MemoryStream memory=new MemoryStream()) {
            using(BinaryWriter writer=new BinaryWriter(memory,Utf8)) {
                writer.Write(Domain); writer.Write(index); writer.Write(fields.Length);
                foreach(string field in fields) writer.Write(field);
                writer.Flush(); body=memory.ToArray();
            }
        }
        Input(body.Length<=Slot-36); byte[] frame=new byte[Slot];
        Buffer.BlockCopy(BitConverter.GetBytes(body.Length),0,frame,0,4);
        Buffer.BlockCopy(body,0,frame,4,body.Length); Buffer.BlockCopy(Digest(body),0,frame,4+body.Length,32);
        return frame;
    }
    static string ReadText(BinaryReader reader) {
        uint length=0;
        for(int shift=0;shift<=28;shift+=7) {
            byte b=reader.ReadByte(); State(shift<28 || (b & 248)==0);
            length|=(uint)(b & 127)<<shift;
            if((b & 128)==0) {
                State(length<=Slot && length<=reader.BaseStream.Length-reader.BaseStream.Position);
                return Utf8.GetString(reader.ReadBytes((int)length));
            }
        }
        throw new PilotGuestReservationException("PilotGuestReservationCorruptState",null);
    }
    static string[] Unpack(byte[] frame,int index) {
        try {
            int length=BitConverter.ToInt32(frame,0); State(length>0 && length<=Slot-36);
            byte[] body=new byte[length], hash=new byte[32];
            Buffer.BlockCopy(frame,4,body,0,length); Buffer.BlockCopy(frame,4+length,hash,0,32);
            State(Equal(hash,Digest(body)));
            for(int i=36+length;i<Slot;i++) State(frame[i]==0);
            using(BinaryReader reader=new BinaryReader(new MemoryStream(body,false),Utf8)) {
                State(ReadText(reader)==Domain && reader.ReadInt32()==index);
                int count=reader.ReadInt32(); State(count>=1 && count<=32);
                string[] fields=new string[count];
                for(int i=0;i<count;i++) fields[i]=ReadText(reader);
                State(reader.BaseStream.Position==length && Equal(Pack(index,fields),frame)); return fields;
            }
        } catch { throw new PilotGuestReservationException("PilotGuestReservationCorruptState",null); }
    }
    static bool Zero(byte[] bytes) { foreach(byte b in bytes) if(b!=0) return false; return true; }
    static string[] Genesis(PilotGuestReservationEnrollment e) {
        string[] fields=new string[20];
        fields[0]=e.Root; fields[1]=e.Admin ? "1" : "0"; fields[2]=e.Strict ? "1" : "0";
        fields[3]=(string)e.DirectoryIdentity["VolumeGuid"]; fields[4]=(string)e.DirectoryIdentity["DirectoryFileId"];
        fields[5]=(string)e.FileIdentity["VolumeGuid"]; fields[6]=(string)e.FileIdentity["DirectoryFileId"];
        fields[7]=(string)e.FileIdentity["FileId"]; Array.Copy(Tuple(e.Tuple),0,fields,8,12); return fields;
    }
    static byte[] ReadSlot(FileStream stream,int index) {
        byte[] bytes=new byte[Slot]; stream.Position=index*Slot; int done=0;
        while(done<Slot) { int n=stream.Read(bytes,done,Slot-done); State(n>0); done+=n; } return bytes;
    }
    static void PositiveText(string value) {
        long n; State(Int64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n) &&
            n>0 && n.ToString(CultureInfo.InvariantCulture)==value);
    }
    static void ServerKey(string value,Hashtable binding) {
        Text(value,1024);
        if((string)binding["Role"]=="Server") { State(value==""); return; }
        string[] fields=value.Split('|'); State(fields.Length==13 && fields[3]=="Server");
        foreach(int i in new int[]{0,1,4,5,8,9,10,11}) State(GuidValue(fields[i])==fields[i]);
        PositiveText(fields[2]); PositiveText(fields[12]); Hash(fields[6]); Hash(fields[7]);
        State(fields[0]==(string)binding["Run"] && fields[1]==(string)binding["Attempt"] &&
            fields[2]==Convert.ToString(binding["Epoch"],CultureInfo.InvariantCulture) &&
            fields[4]!=(string)binding["Vm"] && fields[9]!=(string)binding["Reservation"]);
    }
    static string[] ClaimFields(byte[] frame,PilotGuestReservationEnrollment e) {
        string[] fields=Unpack(frame,1); State(fields.Length==19);
        try {
            State(GuidValue(fields[0])==fields[0]); string[] tuple=Tuple(e.Tuple);
            for(int i=0;i<12;i++) State(fields[i+1]==tuple[i]);
            for(int i=13;i<=15;i++) State(GuidValue(fields[i])==fields[i]);
            PositiveText(fields[16]);
            State(Hash(fields[17])==fields[17]);
            ServerKey(fields[18],e.Tuple);
        } catch { throw new PilotGuestReservationException("PilotGuestReservationCorruptState",null); }
        return fields;
    }
    public static int ReadState(FileStream stream,PilotGuestReservationEnrollment e,byte[] expectedClaim) {
        State(stream.Length==Total);
        byte[] genesis=ReadSlot(stream,0); Unpack(genesis,0); State(Equal(genesis,Pack(0,Genesis(e))));
        byte[] claim=ReadSlot(stream,1), intent=ReadSlot(stream,2), lost=ReadSlot(stream,3);
        if(Zero(claim)) { State(Zero(intent) && Zero(lost) && expectedClaim==null); return 0; }
        string[] fields=ClaimFields(claim,e);
        if(expectedClaim!=null) State(Equal(expectedClaim,claim));
        int state=1;
        if(!Zero(intent)) { Unpack(intent,2); State(Equal(intent,Pack(2,fields))); state|=2; }
        if(!Zero(lost)) {
            string[] terminal=Unpack(lost,3); State(terminal.Length==20 && IsReason(terminal[19]));
            string[] expected=new string[20]; Array.Copy(fields,expected,19); expected[19]=terminal[19];
            State(Equal(lost,Pack(3,expected))); state|=4;
        }
        return state;
    }
    static void Write(FileStream stream,int offset,byte[] bytes) {
        try {
            stream.Position=offset; stream.Write(bytes,0,bytes.Length); stream.Flush(true);
            Need(stream.Length==Total,"PilotGuestReservationUncertainWrite"); stream.Position=offset;
            byte[] read=new byte[bytes.Length]; int done=0;
            while(done<read.Length) {
                int n=stream.Read(read,done,read.Length-done);
                Need(n>0,"PilotGuestReservationUncertainWrite"); done+=n;
            }
            Need(Equal(read,bytes),"PilotGuestReservationUncertainWrite");
        } catch(Exception ex) { throw new PilotGuestReservationException("PilotGuestReservationUncertainWrite",ex); }
    }
    public static PilotGuestReservationEnrollment Provision(FileStream stream,string root,Hashtable binding,
        Hashtable directory,Hashtable file,bool admin,bool strict) {
        Need(stream.Length==0,"PilotGuestReservationBlocked");
        PilotGuestReservationEnrollment e=NewEnrollment(root,binding,directory,file,admin,strict);
        byte[] bytes=new byte[Total]; Buffer.BlockCopy(Pack(0,Genesis(e)),0,bytes,0,Slot);
        Write(stream,0,bytes); State(ReadState(stream,e,null)==0); return e;
    }
    public static PilotGuestReservationEnrollment OpenConnected(FileStream stream,string root,Hashtable binding,
        Hashtable directory,Hashtable file,bool admin,bool strict) {
        Need(stream!=null,"PilotGuestReservationInvalidInput");
        PilotGuestReservationEnrollment e=NewEnrollment(root,binding,directory,file,admin,strict);
        Need(ReadState(stream,e,null)==0,"PilotGuestReservationBlocked");
        return e;
    }
    public static byte[] Claim(FileStream stream,PilotGuestReservationEnrollment e,Hashtable receipt,string server) {
        Need(ReadState(stream,e,null)==0,"PilotGuestReservationBlocked");
        Hashtable r=HostReceipt(receipt,e.Tuple); string[] fields=new string[19];
        fields[0]=Guid.NewGuid().ToString("D"); Array.Copy(Tuple(e.Tuple),0,fields,1,12);
        fields[13]=(string)r["RecordId"]; fields[14]=(string)r["StoreId"]; fields[15]=(string)r["SupervisorPin"];
        fields[16]=Convert.ToString(r["Sequence"],CultureInfo.InvariantCulture); fields[17]=(string)r["TailHash"]; fields[18]=server;
        byte[] claim=Pack(1,fields); Write(stream,Slot,claim); State(ReadState(stream,e,claim)==1); return claim;
    }
    public static int Transition(FileStream stream,PilotGuestReservationEnrollment e,byte[] claim,int slot,string reason) {
        int state=ReadState(stream,e,claim); string[] fields=ClaimFields(claim,e);
        if(slot==2) Need(state==1,"PilotGuestReservationBlocked");
        else {
            Input(slot==3 && IsReason(reason)); Need(state==1 || state==3,"PilotGuestReservationBlocked");
            string[] terminal=new string[20]; Array.Copy(fields,terminal,19); terminal[19]=reason; fields=terminal;
        }
        Write(stream,slot*Slot,Pack(slot,fields));
        int expected=state | (slot==2 ? 2 : 4); State(ReadState(stream,e,claim)==expected); return expected;
    }
}
}
'@
    try { Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop }
    catch { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInteropUnavailable' $_.Exception) }
}

function New-CtsPilotGuestReservationError {
    param([string]$Code, [Exception]$InnerException)
    $exceptionType = 'CtsReliability.PilotGuestReservation.PilotGuestReservationException' -as [type]
    $exception = if ($null -ne $exceptionType) {
        [Activator]::CreateInstance($exceptionType, [object[]]@($Code, $InnerException))
    } else { [IO.IOException]::new($Code, $InnerException) }
    return [Management.Automation.ErrorRecord]::new(
        $exception, $Code, [Management.Automation.ErrorCategory]::InvalidOperation, $null)
}

function Get-CtsPilotGuestReservationFailureCode {
    param([Exception]$Exception)
    for ($cursor = $Exception; $null -ne $cursor; $cursor = $cursor.InnerException) {
        if ($cursor.PSObject.Properties['Code']) {
            $code = [string]$cursor.Code
            if ($code -clike 'PilotGuestReservation*') { return $code }
            if ($code -in @('SharingViolation', 'NativeFailure')) { return 'PilotGuestReservationBlocked' }
            if ($code -eq 'InteropUnavailable') { return 'PilotGuestReservationInteropUnavailable' }
            return 'PilotGuestReservationCustodyMismatch'
        }
    }
    return 'PilotGuestReservationInvalidInput'
}

function ConvertTo-CtsPilotGuestIdentity {
    param([object]$Receipt, [switch]$File)
    $map = @{ VolumeGuid = [string]$Receipt.VolumeGuid; DirectoryFileId = [string]$Receipt.DirectoryFileId }
    if ($File) { $map.FileId = [string]$Receipt.FileId }
    return $map
}

function ConvertTo-CtsPilotGuestFiniteBinding {
    param([hashtable]$Binding)
    $finite = [CtsFiniteBinding]::new()
    foreach ($name in @('Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot', 'SpecHash',
        'ExecutableHash', 'GuardianPin', 'Reservation')) { $finite.$name = $Binding[$name] }
    if (-not $finite.Key()) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput') }
    return $finite
}

function Copy-CtsPilotGuestStartedBinding {
    param([CtsFiniteStartedBinding]$Value)
    if ($null -eq $Value -or $Value.GetType() -ne [CtsFiniteStartedBinding] -or
        $null -eq $Value.Binding -or $Value.Binding.GetType() -ne [CtsFiniteBinding] -or -not $Value.Key()) {
        throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput')
    }
    $copy = [CtsFiniteStartedBinding]::new()
    $copy.Binding = [CtsFiniteBinding]::new()
    foreach ($name in @('Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot', 'SpecHash',
        'ExecutableHash', 'GuardianPin', 'Reservation')) { $copy.Binding.$name = $Value.Binding.$name }
    $copy.Start = $Value.Start; $copy.ChildPin = $Value.ChildPin; $copy.Created = $Value.Created
    return $copy
}

function Get-CtsPilotGuestOriginalServer {
    param([CtsFiniteBinding]$Binding, [CtsFiniteStartedBinding]$OriginalServer)
    if ($Binding.Role -eq [CtsFiniteRole]::Server) {
        if ($null -ne $OriginalServer) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput') }
        return $null
    }
    $server = Copy-CtsPilotGuestStartedBinding $OriginalServer
    if ($server.Binding.Role -ne [CtsFiniteRole]::Server -or $server.Binding.Run -ne $Binding.Run -or
        $server.Binding.Attempt -ne $Binding.Attempt -or $server.Binding.Epoch -ne $Binding.Epoch -or
        $server.Binding.Vm -eq $Binding.Vm -or $server.Binding.Reservation -eq $Binding.Reservation) {
        throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput')
    }
    return $server
}

function New-CtsPilotGuestReservationOffline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRootPath,
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][switch]$OfflineContract,
        [bool]$RequireAdminOwner = $true,
        [switch]$StrictVolumeRootAcl
    )
    $directory = $null; $file = $null
    try {
        Initialize-CtsPilotGuestReservationType
        if (-not $OfflineContract) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationOfflineContractRequired') }
        $engine = 'CtsReliability.PilotGuestReservation.Engine' -as [type]
        $tuple = $engine::Binding($Binding)
        $policy = @{ RequireAdminOwner = $RequireAdminOwner; StrictVolumeRootAcl = $StrictVolumeRootAcl.IsPresent }
        $directory = Open-CtsPilotProtectedDirectory -TrustedRoot $TrustedRootPath -DirectoryPath $TrustedRootPath @policy
        if ([IO.Directory]::GetFileSystemEntries($TrustedRootPath).Length -ne 0) {
            throw (New-CtsPilotGuestReservationError 'PilotGuestReservationBlocked')
        }
        $directory.VerifyStillPinned()
        $file = New-CtsPilotProtectedMutableFile -TrustedRoot $TrustedRootPath `
            -FilePath (Join-Path $TrustedRootPath 'reservation.pilot-lock') @policy
        $file.VerifyStillPinned()
        $ticket = $engine::Provision($file.BorrowStream(), $TrustedRootPath, $tuple,
            (ConvertTo-CtsPilotGuestIdentity $directory), (ConvertTo-CtsPilotGuestIdentity $file.IdentityReceipt -File),
            $RequireAdminOwner, $StrictVolumeRootAcl.IsPresent)
        $file.VerifyStillPinned(); $directory.VerifyStillPinned()
        return $ticket
    } catch { throw (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $_.Exception) $_.Exception) }
    finally {
        try { if ($null -ne $file) { $file.Dispose() } }
        finally { if ($null -ne $directory) { $directory.Dispose() } }
    }
}

class PilotGuestReservationGuard : System.IDisposable {
    hidden [object]$_enrollment
    hidden [type]$_engine
    hidden [object]$_custody
    hidden [byte[]]$_claim
    hidden [int]$_durable
    hidden [hashtable]$_binding
    hidden [hashtable]$_receipt
    hidden [string]$_receiptKey
    hidden [CtsFiniteBinding]$_finiteBinding
    hidden [CtsFiniteStartedBinding]$_server
    hidden [CtsFiniteFence]$_fence
    hidden [guid]$_start
    hidden [long]$_deadline
    hidden [long]$_maximumLease
    hidden [long]$_maximumListener
    hidden [long]$_lastNow
    hidden [long]$_frequency
    hidden [guid]$_challenge
    hidden [long]$_candidate
    hidden [string]$_serverKey = ''
    hidden [string]$_childKey = ''
    hidden [string]$_reason = ''
    hidden [PilotGuestReservationState]$_state = [PilotGuestReservationState]::Uncertain
    hidden [bool]$_disposed

    PilotGuestReservationGuard([object]$Enrollment, [hashtable]$HostUseReceipt,
        [CtsFiniteStartedBinding]$OriginalServer, [object]$LeaseDeadlineTimestamp,
        [long]$MaximumLeaseTicks, [long]$MaximumListenerAgeTicks, [bool]$OfflineContract) {
        try {
            Initialize-CtsPilotGuestReservationType
            $this._engine = 'CtsReliability.PilotGuestReservation.Engine' -as [type]
            $this._enrollment = $this._engine::Consume($Enrollment)
            if (-not $OfflineContract) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationOfflineContractRequired') }
            $this._binding = $this._engine::Binding($this._enrollment.Binding)
            $this._receipt = $this._engine::HostReceipt($HostUseReceipt, $this._binding)
            $this._receiptKey = $this._engine::ReceiptKey($this._receipt, $this._binding)
            $this._start = [guid]$this._receipt.RecordId
            $this._finiteBinding = ConvertTo-CtsPilotGuestFiniteBinding $this._binding
            $this._server = Get-CtsPilotGuestOriginalServer $this._finiteBinding $OriginalServer
            if ($null -ne $this._server) { $this._serverKey = $this._server.Key() }
            $this._frequency = [Diagnostics.Stopwatch]::Frequency
            $this._lastNow = [Diagnostics.Stopwatch]::GetTimestamp()
            if ($LeaseDeadlineTimestamp -isnot [long] -or $MaximumLeaseTicks -le 0 -or
                $MaximumListenerAgeTicks -le 0 -or $this._frequency -le 0 -or $this._lastNow -lt 0) {
                throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput')
            }
            $this._deadline = $LeaseDeadlineTimestamp
            $this._maximumLease = $MaximumLeaseTicks; $this._maximumListener = $MaximumListenerAgeTicks
            # Subtract only when deadline > nonnegative now: no overflowing now+maximum.
            if ($this._deadline -gt $this._lastNow -and $this._deadline - $this._lastNow -gt $MaximumLeaseTicks) {
                throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput')
            }
            $e = $this._enrollment
            $this._custody = Open-CtsPilotProtectedMutableFile -TrustedRoot $e.TrustedRootPath `
                -FilePath (Join-Path $e.TrustedRootPath 'reservation.pilot-lock') -IdentityReceipt $e.FileReceipt `
                -RequireAdminOwner:$e.RequireAdminOwner -StrictVolumeRootAcl:$e.StrictVolumeRootAcl
            $this._custody.VerifyStillPinned()
            $this._claim = $this._engine::Claim($this._custody.BorrowStream(), $e, $this._receipt, $this._serverKey)
            $this._durable = 1; $this._state = [PilotGuestReservationState]::Claimed
            # Check expiry BEFORE the finite constructor, which rejects expired input.
            if (-not $this.Alive()) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationBlocked') }
            $this._fence = [CtsFiniteFence]::new([CtsFiniteSite]::GuestStart, $this._finiteBinding,
                $this._server, $this._lastNow, $this._deadline, $this._maximumLease, $this._maximumListener)
            if (-not $this.Alive()) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationBlocked') }
        } catch {
            $failure = $_.Exception
            try {
                if ($this._durable -gt 0 -and $this._state -ne [PilotGuestReservationState]::Lost -and
                    $this._state -ne [PilotGuestReservationState]::Uncertain) { $null = $this.Lose('CallerLost') }
            } finally { if ($null -ne $this._custody) { $this._custody.Dispose(); $this._custody = $null } }
            throw (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $failure) $failure)
        }
    }

    hidden [hashtable] Result([PilotGuestReservationOutcome]$Outcome, [string]$Reason) {
        return @{
            Outcome = $Outcome; State = $this._state; Reason = $Reason; Binding = $this._binding.Clone()
            Start = $this._start; LeaseDeadlineTimestamp = $this._deadline; ClockFrequency = $this._frequency
            Challenge = [guid]::Empty; ChallengeDeadlineTimestamp = [long]0
            OriginalServerKey = $this._serverKey; OriginalChildKey = $this._childKey
            AuthorityModel = 'CallerSuppliedOfflineContract'; AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
        }
    }

    hidden [hashtable] Refusal() {
        if ($this._disposed) { return $this.Result([PilotGuestReservationOutcome]::Disposed, 'Disposed') }
        if ($this._state -eq [PilotGuestReservationState]::Lost) { return $this.Result([PilotGuestReservationOutcome]::Lost, $this._reason) }
        return $this.Result([PilotGuestReservationOutcome]::Uncertain, $this._reason)
    }

    hidden [void] Persist([int]$Slot, [string]$Reason) {
        try {
            $this._custody.VerifyStillPinned()
            $this._durable = $this._engine::Transition($this._custody.BorrowStream(),
                $this._enrollment, $this._claim, $Slot, $Reason)
            $this._custody.VerifyStillPinned()
        } catch {
            $this._state = [PilotGuestReservationState]::Uncertain
            $this._reason = 'UncertainWrite'
            if ($null -ne $this._fence) { $this._fence.Lose() }
            throw (New-CtsPilotGuestReservationError 'PilotGuestReservationUncertainWrite' $_.Exception)
        }
    }

    hidden [bool] Alive() {
        if ($this._disposed -or $this._state -in @([PilotGuestReservationState]::Lost, [PilotGuestReservationState]::Uncertain)) { return $false }
        try {
            $this._custody.VerifyStillPinned()
            if ($this._engine::ReadState($this._custody.BorrowStream(), $this._enrollment, $this._claim) -ne $this._durable) {
                throw (New-CtsPilotGuestReservationError 'PilotGuestReservationCorruptState')
            }
        } catch { $null = $this.Lose('CustodyLost'); return $false }
        # Sample AFTER custody/framing I/O, including the final intent readback.
        try {
            $sample = [Diagnostics.Stopwatch]::GetTimestamp()
            $frequencyMatches = [Diagnostics.Stopwatch]::Frequency -eq $this._frequency
        } catch { $null = $this.Lose('ClockUncertain'); return $false }
        if ($sample -lt 0 -or -not $frequencyMatches) {
            $null = $this.Lose('ClockUncertain'); return $false
        }
        if ($sample -lt $this._lastNow) { $null = $this.Lose('ClockRegressed'); return $false }
        $this._lastNow = $sample
        if ($sample -ge $this._deadline) { $null = $this.Lose('LeaseExpired'); return $false }
        if ($null -ne $this._fence -and -not $this._fence.CheckLease($sample)) {
            $null = $this.Lose('ClockUncertain'); return $false
        }
        return $true
    }

    [hashtable] Tick() {
        if (-not $this.Alive()) { return $this.Refusal() }
        return $this.Result([PilotGuestReservationOutcome]::LeaseValid, '')
    }

    [hashtable] IssueRenewalChallenge() {
        if (-not $this.Alive()) { return $this.Refusal() }
        if ($this._challenge -ne [guid]::Empty) { return $this.Result([PilotGuestReservationOutcome]::Denied, 'RenewalPending') }
        if ($this._lastNow -gt [long]::MaxValue - $this._maximumLease) { return $this.Lose('ClockUncertain') }
        $this._candidate = $this._lastNow + $this._maximumLease
        $this._challenge = [guid]::NewGuid()
        $result = $this.Result([PilotGuestReservationOutcome]::RenewalChallengeIssued, '')
        $result.Challenge = $this._challenge; $result.ChallengeDeadlineTimestamp = $this._candidate
        return $result
    }

    [hashtable] AcceptRenewal([hashtable]$Binding, [guid]$Challenge) {
        if (-not $this.Alive()) { return $this.Refusal() }
        try { $matches = $this._engine::SameBinding($Binding, $this._binding) }
        catch { $matches = $false }
        if (-not $matches -or $Challenge -eq [guid]::Empty -or $Challenge -ne $this._challenge) {
            return $this.Lose('RenewalRejected')
        }
        if (-not $this.Alive()) { return $this.Refusal() }
        if (-not $this._fence.Renew($this._finiteBinding, $this._lastNow, $this._candidate)) {
            return $this.Lose('RenewalRejected')
        }
        $this._deadline = $this._candidate; $this._candidate = 0; $this._challenge = [guid]::Empty
        if (-not $this.Alive()) { return $this.Refusal() }
        return $this.Result([PilotGuestReservationOutcome]::Renewed, '')
    }

    hidden [string] ListenerFailure([CtsFiniteStartedBinding]$Listener, [object]$Observed) {
        if (-not $this._serverKey) { return '' }
        if ($null -eq $Listener -or $Listener.GetType() -ne [CtsFiniteStartedBinding] -or
            $null -eq $Listener.Binding -or $Listener.Binding.GetType() -ne [CtsFiniteBinding] -or
            $Listener.Key() -cne $this._serverKey) { return 'ListenerMismatch' }
        if ($Observed -isnot [long] -or $Observed -lt 0 -or $Observed -gt $this._lastNow) { return 'ClockUncertain' }
        if ($this._lastNow - $Observed -ge $this._maximumListener) { return 'ListenerStale' }
        return ''
    }

    [hashtable] ReserveNativeCreateIntent([hashtable]$Binding, [hashtable]$HostUseReceipt,
        [object]$ExecutableCustody, [CtsFiniteStartedBinding]$Listener, [object]$ListenerObservedTimestamp) {
        if (-not $this.Alive()) { return $this.Refusal() }
        if ($this._state -eq [PilotGuestReservationState]::Spent) { return $this.Result([PilotGuestReservationOutcome]::Denied, 'AlreadySpent') }
        try { $matches = $this._engine::SameBinding($Binding, $this._binding) }
        catch { $matches = $false }
        if (-not $matches) { return $this.Lose('IdentityMismatch') }
        try { $receiptMatches = $this._engine::ReceiptKey($HostUseReceipt, $this._binding) -ceq $this._receiptKey }
        catch { $receiptMatches = $false }
        if (-not $receiptMatches) { return $this.Lose('HostReceiptMismatch') }
        $listenerReason = $this.ListenerFailure($Listener, $ListenerObservedTimestamp)
        if ($listenerReason) { return $this.Lose($listenerReason) }
        $custodyType = 'CtsReliability.PilotCustody.FileCustody' -as [type]
        $executableValid = $false
        try {
            if ($null -ne $ExecutableCustody -and $null -ne $custodyType -and
                $ExecutableCustody.GetType() -eq $custodyType -and $ExecutableCustody.IsExecutable -and
                -not $ExecutableCustody.IsDisposed -and -not $ExecutableCustody.IsFaulted -and
                $ExecutableCustody.ContentReceipt.Sha256 -ceq $this._binding.ExecutableHash) {
                $ExecutableCustody.RecheckBeforeNativeCreate()
                $executableValid = $true
            }
        } catch { $executableValid = $false }
        if (-not $executableValid) { return $this.Lose('CustodyLost') }
        if (-not $this.Alive()) { return $this.Refusal() }
        $listenerReason = $this.ListenerFailure($Listener, $ListenerObservedTimestamp)
        if ($listenerReason) { return $this.Lose($listenerReason) }
        $observed = [long]0
        if ($this._serverKey) { $observed = $ListenerObservedTimestamp }
        if (-not $this._fence.Spend($this._finiteBinding, $this._lastNow, $Listener, $observed)) {
            return $this.Lose('AlreadySpent')
        }
        $this._state = [PilotGuestReservationState]::Spent
        $this.Persist(2, '')
        if (-not $this.Alive()) { return $this.Refusal() }
        $listenerReason = $this.ListenerFailure($Listener, $ListenerObservedTimestamp)
        if ($listenerReason) { return $this.Lose($listenerReason) }
        return $this.Result([PilotGuestReservationOutcome]::NativeCreateIntentRecorded, '')
    }

    [hashtable] BindOriginalChild([CtsFiniteStartedBinding]$Child) {
        if (-not $this.Alive()) { return $this.Refusal() }
        if ($this._childKey) { return $this.Lose('AlreadyBound') }
        if ($this._state -ne [PilotGuestReservationState]::Spent -or $null -eq $Child -or
            $Child.GetType() -ne [CtsFiniteStartedBinding] -or $null -eq $Child.Binding -or
            $Child.Binding.GetType() -ne [CtsFiniteBinding] -or $Child.Start -ne $this._start -or
            $Child.Binding.Key() -cne $this._finiteBinding.Key() -or -not $Child.Key()) {
            return $this.Lose('IdentityMismatch')
        }
        if (-not $this._fence.BindOriginalChild($Child)) { return $this.Lose('IdentityMismatch') }
        $this._childKey = $Child.Key()
        return $this.Result([PilotGuestReservationOutcome]::OriginalChildBound, '')
    }

    [hashtable] Lose([string]$Reason) {
        if (-not $this._engine::IsReason($Reason)) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput') }
        if ($this._disposed -or $this._state -in @([PilotGuestReservationState]::Lost, [PilotGuestReservationState]::Uncertain)) {
            return $this.Refusal()
        }
        $this._reason = $Reason; $this._challenge = [guid]::Empty; $this._candidate = 0
        if ($null -ne $this._fence) { $this._fence.Lose() }
        $this.Persist(3, $Reason)
        $this._state = [PilotGuestReservationState]::Lost
        return $this.Result([PilotGuestReservationOutcome]::Lost, $this._reason)
    }

    [void] Dispose() {
        if ($this._disposed) { return }
        try {
            if ($this._state -in @([PilotGuestReservationState]::Claimed, [PilotGuestReservationState]::Spent)) {
                $null = $this.Lose('Disposed')
            }
        } finally {
            $this._disposed = $true
            try { if ($null -ne $this._custody) { $this._custody.Dispose() } }
            finally { $this._custody = $null; $this._state = [PilotGuestReservationState]::Disposed }
        }
    }
}

function New-CtsPilotGuestReservationConnected {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRootPath,
        [Parameter(Mandatory)][hashtable]$Binding,
        [bool]$RequireAdminOwner = $true,
        [switch]$StrictVolumeRootAcl
    )
    try {
        Initialize-CtsPilotGuestReservationType
        $engine = 'CtsReliability.PilotGuestReservation.Engine' -as [type]
        $ticket = New-CtsPilotGuestReservationOffline -TrustedRootPath $TrustedRootPath -Binding $Binding `
            -OfflineContract -RequireAdminOwner $RequireAdminOwner -StrictVolumeRootAcl:$StrictVolumeRootAcl.IsPresent
        $fileReceipt = @{
            VolumeGuid      = [string]$ticket.FileReceipt.VolumeGuid
            DirectoryFileId = [string]$ticket.FileReceipt.DirectoryFileId
            FileId          = [string]$ticket.FileReceipt.FileId
        }
        $directoryReceipt = @{
            VolumeGuid      = [string]$ticket.RootReceipt.VolumeGuid
            DirectoryFileId = [string]$ticket.RootReceipt.DirectoryFileId
        }
        return @{
            TrustedRootPath      = [string]$ticket.TrustedRootPath
            FileReceipt          = $fileReceipt
            DirectoryReceipt     = $directoryReceipt
            Binding              = $ticket.Binding
            RequireAdminOwner    = [bool]$ticket.RequireAdminOwner
            StrictVolumeRootAcl  = [bool]$ticket.StrictVolumeRootAcl
            EnrollmentSha256     = [string]$engine::EnrollmentDigest($ticket)
            AuthorityModel       = 'ConnectedGuestProvisionedState'
            AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
        }
    } catch {
        $PSCmdlet.ThrowTerminatingError(
            (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $_.Exception) $_.Exception))
    }
}

function New-CtsPilotGuestReservationGuard {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Enrollment,
        [Parameter(Mandatory)][hashtable]$HostUseReceipt,
        [Parameter(Mandatory)][object]$LeaseDeadlineTimestamp,
        [Parameter(Mandatory)][long]$MaximumLeaseTicks,
        [Parameter(Mandatory)][long]$MaximumListenerAgeTicks,
        [Parameter(Mandatory)][switch]$OfflineContract,
        [CtsFiniteStartedBinding]$OriginalServer
    )
    try {
        return [PilotGuestReservationGuard]::new($Enrollment, $HostUseReceipt, $OriginalServer,
            $LeaseDeadlineTimestamp, $MaximumLeaseTicks, $MaximumListenerAgeTicks, $OfflineContract.IsPresent)
    } catch {
        $PSCmdlet.ThrowTerminatingError(
            (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $_.Exception) $_.Exception))
    }
}

function New-CtsPilotGuestReservationGuardConnected {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRootPath,
        [Parameter(Mandatory)][object]$FileReceipt,
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][hashtable]$HostUseReceipt,
        [AllowNull()][CtsFiniteStartedBinding]$OriginalServer,
        [Parameter(Mandatory)][object]$LeaseDeadlineTimestamp,
        [Parameter(Mandatory)][long]$MaximumLeaseTicks,
        [Parameter(Mandatory)][long]$MaximumListenerAgeTicks,
        [bool]$RequireAdminOwner = $true,
        [switch]$StrictVolumeRootAcl,
        [switch]$ConnectedContract
    )
    $directory = $null; $attemptFile = $null; $lockFile = $null
    try {
        Initialize-CtsPilotGuestReservationType
        if (-not $ConnectedContract) {
            throw (New-CtsPilotGuestReservationError 'PilotGuestReservationConnectedContractRequired')
        }
        $engine = 'CtsReliability.PilotGuestReservation.Engine' -as [type]
        # Reject malformed parameters/path/binding before creating reservation.attempt.
        $engine::ValidateRootPath($TrustedRootPath)
        $tuple = $engine::Binding($Binding)
        if ($LeaseDeadlineTimestamp -isnot [long] -or $MaximumLeaseTicks -le 0 -or $MaximumListenerAgeTicks -le 0) {
            throw (New-CtsPilotGuestReservationError 'PilotGuestReservationInvalidInput')
        }
        $policy = @{ RequireAdminOwner = $RequireAdminOwner; StrictVolumeRootAcl = $StrictVolumeRootAcl.IsPresent }
        $directory = Open-CtsPilotProtectedDirectory -TrustedRoot $TrustedRootPath -DirectoryPath $TrustedRootPath @policy
        $directory.VerifyStillPinned()

        # Durable single-use attempt marker created exclusively (FILE_CREATE) before FileReceipt/HostUseReceipt/Claim.
        $attemptPath = Join-Path $TrustedRootPath 'reservation.attempt'
        $attemptFile = New-CtsPilotProtectedMutableFile -TrustedRoot $TrustedRootPath -FilePath $attemptPath @policy
        try {
            $attemptFile.VerifyStillPinned()
            $attemptFrame = "ATTEMPT|$($tuple.Run)|$($tuple.Attempt)|$($tuple.Epoch)|$($tuple.Role)|$($tuple.Reservation)`n"
            $attemptBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($attemptFrame)
            $attemptStream = $attemptFile.BorrowStream()
            $attemptStream.Position = 0
            $attemptStream.Write($attemptBytes, 0, $attemptBytes.Length)
            $attemptStream.Flush($true)
            if ($attemptStream.Length -ne $attemptBytes.Length) {
                throw (New-CtsPilotGuestReservationError 'PilotGuestReservationUncertainWrite')
            }
            $attemptFile.VerifyStillPinned()
        } catch {
            if ($_.Exception.PSObject.Properties['Code']) { throw }
            throw (New-CtsPilotGuestReservationError 'PilotGuestReservationUncertainWrite' $_.Exception)
        } finally {
            if ($null -ne $attemptFile) { $attemptFile.Dispose(); $attemptFile = $null }
        }
        $directory.VerifyStillPinned()

        $identity = ConvertTo-CtsPilotCustodyReceipt -Value $FileReceipt
        $lockPath = Join-Path $TrustedRootPath 'reservation.pilot-lock'
        $lockFile = Open-CtsPilotProtectedMutableFile -TrustedRoot $TrustedRootPath `
            -FilePath $lockPath -IdentityReceipt $identity @policy
        $lockFile.VerifyStillPinned()
        $directory.VerifyStillPinned()
        $internalEnrollment = $engine::OpenConnected($lockFile.BorrowStream(), $TrustedRootPath, $tuple,
            (ConvertTo-CtsPilotGuestIdentity $directory), (ConvertTo-CtsPilotGuestIdentity $lockFile.IdentityReceipt -File),
            $RequireAdminOwner, $StrictVolumeRootAcl.IsPresent)
        $lockFile.Dispose(); $lockFile = $null
        $directory.VerifyStillPinned()

        return [PilotGuestReservationGuard]::new($internalEnrollment, $HostUseReceipt, $OriginalServer,
            $LeaseDeadlineTimestamp, $MaximumLeaseTicks, $MaximumListenerAgeTicks, $true)
    } catch {
        $PSCmdlet.ThrowTerminatingError(
            (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $_.Exception) $_.Exception))
    } finally {
        try { if ($null -ne $lockFile) { $lockFile.Dispose() } }
        finally {
            try { if ($null -ne $attemptFile) { $attemptFile.Dispose() } }
            finally { if ($null -ne $directory) { $directory.Dispose() } }
        }
    }
}

function Use-CtsPilotGuestReservationHostDispatchFence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][CtsFiniteFence]$Fence,
        [Parameter(Mandatory)][hashtable]$Binding,
        [Parameter(Mandatory)][switch]$OfflineContract,
        [CtsFiniteStartedBinding]$OriginalServer,
        [CtsFiniteStartedBinding]$Listener,
        [object]$ListenerObservedTimestamp
    )
    $reason = ''; $tuple = @{}; $serverKey = ''
    try {
        Initialize-CtsPilotGuestReservationType
        if (-not $OfflineContract) { throw (New-CtsPilotGuestReservationError 'PilotGuestReservationOfflineContractRequired') }
        $engine = 'CtsReliability.PilotGuestReservation.Engine' -as [type]
        $tuple = $engine::Binding($Binding)
        $finite = ConvertTo-CtsPilotGuestFiniteBinding $tuple
        $server = Get-CtsPilotGuestOriginalServer $finite $OriginalServer
        if ($null -ne $server) { $serverKey = $server.Key() }
        if ($Fence.GetType() -ne [CtsFiniteFence] -or $Fence.FenceSite() -ne [CtsFiniteSite]::HostDispatch) { $reason = 'IdentityMismatch' }
        elseif ($Fence.IsSpent()) { $reason = 'AlreadySpent' }
        $observed = [long]0
        $now = [Diagnostics.Stopwatch]::GetTimestamp()
        if ($now -lt 0 -or [Diagnostics.Stopwatch]::Frequency -le 0) { $reason = 'ClockUncertain' }
        if (-not $reason -and $serverKey) {
            if ($null -eq $Listener -or $Listener.GetType() -ne [CtsFiniteStartedBinding] -or
                $null -eq $Listener.Binding -or $Listener.Binding.GetType() -ne [CtsFiniteBinding] -or
                $Listener.Key() -cne $serverKey) { $reason = 'ListenerMismatch' }
            elseif ($ListenerObservedTimestamp -isnot [long] -or $ListenerObservedTimestamp -lt 0 -or
                $ListenerObservedTimestamp -gt $now) { $reason = 'ClockUncertain' }
            else { $observed = $ListenerObservedTimestamp }
        }
        if (-not $reason -and -not $Fence.Spend($finite, $now, $Listener, $observed)) { $reason = 'ListenerStale' }
    } catch {
        $Fence.Lose()
        throw (New-CtsPilotGuestReservationError (Get-CtsPilotGuestReservationFailureCode $_.Exception) $_.Exception)
    }
    if ($reason) { $Fence.Lose() }
    return @{
        Outcome = $(if ($reason) { [PilotGuestReservationOutcome]::Lost } else { [PilotGuestReservationOutcome]::LeaseValid })
        State = $(if ($reason) { [PilotGuestReservationState]::Lost } else { [PilotGuestReservationState]::Spent })
        Reason = $reason; Binding = $tuple; Start = [guid]::Empty; LeaseDeadlineTimestamp = [long]0
        ClockFrequency = [long][Diagnostics.Stopwatch]::Frequency; Challenge = [guid]::Empty
        ChallengeDeadlineTimestamp = [long]0; OriginalServerKey = $serverKey; OriginalChildKey = ''
        AuthorityModel = 'CallerSuppliedOfflineContract'; AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'
    }
}
