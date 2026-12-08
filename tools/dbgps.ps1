# Temporary: does a thread starting in private memory survive calling Sleep in a non-Python host?
param([string]$what = "sleep")
$src = @"
using System;
using System.Runtime.InteropServices;
public static class T {
  [DllImport("kernel32")] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);
  [DllImport("kernel32")] static extern IntPtr CreateThread(IntPtr sa, UIntPtr st, IntPtr start, IntPtr par, uint f, out uint tid);
  [DllImport("kernel32")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32")] static extern bool GetExitCodeThread(IntPtr h, out uint code);
  [DllImport("kernel32")] static extern IntPtr GetModuleHandle(string n);
  [DllImport("kernel32")] static extern IntPtr GetProcAddress(IntPtr m, string p);
  public static int Run(string what) {
    IntPtr code = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x10000, 0x3000, 0x40);
    IntPtr k32 = GetModuleHandle("kernel32");
    IntPtr sleep = GetProcAddress(k32, "Sleep");
    IntPtr leaf = GetProcAddress(k32, "GetCurrentThreadId");
    byte[] body;
    byte[] pre = {0x48,0x83,0xec,0x28,0x48,0xb9,0x01,0,0,0,0x48,0xb8};
    byte[] post = {0xff,0xd0,0x48,0x83,0xc4,0x28,0xc3};
    IntPtr target = what == "leaf" ? leaf : sleep;
    byte[] addr = BitConverter.GetBytes(target.ToInt64());
    body = new byte[pre.Length + 8 + post.Length];
    pre.CopyTo(body, 0); addr.CopyTo(body, pre.Length); post.CopyTo(body, pre.Length + 8);
    Marshal.Copy(body, 0, code, body.Length);
    uint tid; IntPtr h = CreateThread(IntPtr.Zero, UIntPtr.Zero, code, IntPtr.Zero, 0, out tid);
    Console.WriteLine("created {0} code 0x{1:X} target 0x{2:X}", tid, code.ToInt64(), target.ToInt64());
    uint r = WaitForSingleObject(h, 2000);
    uint exit; GetExitCodeThread(h, out exit);
    Console.WriteLine("wait result {0}, thread exit code 0x{1:X}", r, exit);
    return 0;
  }
}
"@
Add-Type -TypeDefinition $src
[void][T]::Run($what)
"process alive after the call"
