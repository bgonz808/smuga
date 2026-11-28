# What each of our running programs holds open: handles by type, and
# (where the process can be opened) the names of the named ones.
#
#     pwsh -NoProfile -File scripts/handles.ps1
#
# Read-only. Run as the signed-in user it names the tray's objects and
# only counts the service's by type: the service is SYSTEM's, and naming
# its objects takes an elevated run. A type whose name is not found is
# shown by its number (Windows numbers them per version); the largest
# such group in any process is normally ETW registrations, which cannot
# be copied to be asked their name. A token is shown with whose it is
# and of which kind, since tokens have no names.
$src = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public class SmugaHandles {
 [DllImport("ntdll")] static extern int NtQuerySystemInformation(int c, IntPtr b, int l, out int r);
 [DllImport("ntdll")] static extern int NtQueryObject(IntPtr h, int c, IntPtr b, int l, out int r);
 [DllImport("kernel32")] static extern IntPtr OpenProcess(int a, bool i, int p);
 [DllImport("kernel32")] static extern bool DuplicateHandle(IntPtr sp, IntPtr sh, IntPtr tp, out IntPtr th, int a, bool i, int o);
 [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32")] static extern int GetFileType(IntPtr h);
 [DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, int l, out int r);
 [DllImport("advapi32", CharSet=CharSet.Unicode)] static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr s);
 [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr p);
 // Whose token, and of which kind: a token has no name, and the question
 // for a service is whether it is its own or somebody else's.
 static string Token(IntPtr t){ IntPtr b=Marshal.AllocHGlobal(512); int r; string s="";
  if(GetTokenInformation(t,1,b,512,out r)){ IntPtr str; if(ConvertSidToStringSidW(Marshal.ReadIntPtr(b),out str)){ s="user "+Marshal.PtrToStringUni(str); LocalFree(str);} } else s="(cannot be asked: no query right on this handle)";
  if(GetTokenInformation(t,8,b,512,out r)) s+=Marshal.ReadInt32(b)==1?", primary (a process's own)":", impersonation (standing in for someone)";
  if(GetTokenInformation(t,9,b,512,out r)) s+=", level "+Marshal.ReadInt32(b);
  Marshal.FreeHGlobal(b); return s; }
 static string UStr(IntPtr p){ int len=(ushort)Marshal.ReadInt16(p); IntPtr buf=Marshal.ReadIntPtr(p,8); return (buf==IntPtr.Zero||len==0)?"":Marshal.PtrToStringUni(buf,len/2); }
 public static Dictionary<int,string> TypeNames=new Dictionary<int,string>();
 // One row per handle: type number | name | access mask.
 public static List<string> For(int pid){
  var rows=new List<string>(); int n=1<<24,r; IntPtr b; int st;
  while(true){ b=Marshal.AllocHGlobal(n); st=NtQuerySystemInformation(64,b,n,out r); if(st==unchecked((int)0xC0000004)){Marshal.FreeHGlobal(b); n*=2; continue;} break; }
  if(st!=0){ rows.Add("0|query failed|0"); return rows; }
  long count=Marshal.ReadInt64(b); long p=b.ToInt64()+16; IntPtr proc=OpenProcess(0x40,false,pid); // PROCESS_DUP_HANDLE
  IntPtr nb=Marshal.AllocHGlobal(8192); int rr;
  for(long i=0;i<count;i++,p+=40){ IntPtr e=new IntPtr(p); if(Marshal.ReadInt64(e,8)!=pid) continue;
   long hv=Marshal.ReadInt64(e,16); int access=Marshal.ReadInt32(e,24); int ti=(ushort)Marshal.ReadInt16(e,30); string name="";
   IntPtr dup;
   if(proc!=IntPtr.Zero && DuplicateHandle(proc,new IntPtr(hv),GetCurrentProcess(),out dup,0,false,2)){
     if(NtQueryObject(dup,2,nb,8192,out rr)==0) TypeNames[ti]=UStr(nb);
     string t=TypeNames.ContainsKey(ti)?TypeNames[ti]:"";
     // Asking a pipe for its name can wait for ever: not asked.
     if(t=="Token") name=Token(dup); else if(t=="File" && GetFileType(dup)!=1) name="(pipe or device)"; else if(NtQueryObject(dup,1,nb,8192,out rr)==0) name=UStr(nb);
     CloseHandle(dup); }
   rows.Add(ti+"|"+name+"|0x"+access.ToString("X")); }
  Marshal.FreeHGlobal(nb); Marshal.FreeHGlobal(b); if(proc!=IntPtr.Zero) CloseHandle(proc); return rows; }
}
'@
Add-Type $src
$null = [SmugaHandles]::For($PID)   # learns type names from this process
$found = foreach ($name in 'smuga-tray', 'smuga-service') {
    $p = Get-Process $name -ErrorAction SilentlyContinue
    if ($p) { [pscustomobject]@{ Name = $name; Rows = [SmugaHandles]::For($p.Id) } }
}
$names = [SmugaHandles]::TypeNames
foreach ($f in $found) {
    "== $($f.Name): $($f.Rows.Count) handles, by type"
    $f.Rows | ForEach-Object { $i = [int]($_ -split '\|')[0]; if ($names.ContainsKey($i)) { $names[$i] } else { "type $i" } } |
        Group-Object | Sort-Object Count -Descending | ForEach-Object { "  {0,4}  {1}" -f $_.Count, $_.Name }
    $named = $f.Rows | ForEach-Object { $c = $_ -split '\|'; if ($c[1]) { "{0}: {1}" -f $names[[int]$c[0]], ($c[1] -replace 'Users\[^\]+', 'Users\(user)' -replace 'S-1-5-21-[0-9-]+', '(sid)') } }
    if ($named) { "   named:"; $named | Group-Object | Sort-Object Name | ForEach-Object { "  {0,3}x {1}" -f $_.Count, $_.Name } } else { "   (names not readable from this account)" }
}
