// Temporary: does a thread starting in private memory survive calling an API in a plain .NET host?
// csc /platform:x64 /out:<dir>\dbgcs.exe dbgcs.cs ; dbgcs.exe sleep|leaf
using System;
using System.Runtime.InteropServices;

public static class P
{
    [DllImport("kernel32")] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);
    [DllImport("kernel32")] static extern IntPtr CreateThread(IntPtr sa, UIntPtr st, IntPtr start, IntPtr par, uint f, out uint tid);
    [DllImport("kernel32")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32")] static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32")] static extern IntPtr GetModuleHandle(string n);
    [DllImport("kernel32")] static extern IntPtr GetProcAddress(IntPtr m, string p);

    static void Log(string s) { Console.WriteLine(s); Console.Out.Flush(); }

    public static int Main(string[] args)
    {
        string what = args.Length > 0 ? args[0] : "sleep";
        Log("start " + what);
        IntPtr code = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x10000, 0x3000, 0x40);
        IntPtr target = GetProcAddress(GetModuleHandle("kernel32"), what == "leaf" ? "GetCurrentThreadId" : "Sleep");
        Log("alloc 0x" + code.ToInt64().ToString("X") + " target 0x" + target.ToInt64().ToString("X"));
        byte[] pre = { 0x48, 0x83, 0xec, 0x28, 0x48, 0xb9, 0x01, 0, 0, 0, 0x48, 0xb8 };
        byte[] post = { 0xff, 0xd0, 0x48, 0x83, 0xc4, 0x28, 0xc3 };
        byte[] body = new byte[pre.Length + 8 + post.Length];
        pre.CopyTo(body, 0);
        BitConverter.GetBytes(target.ToInt64()).CopyTo(body, pre.Length);
        post.CopyTo(body, pre.Length + 8);
        Marshal.Copy(body, 0, code, body.Length);
        uint tid;
        IntPtr h = CreateThread(IntPtr.Zero, UIntPtr.Zero, code, IntPtr.Zero, 0, out tid);
        Log("thread " + tid + " created");
        uint r = WaitForSingleObject(h, 2000);
        uint exit;
        GetExitCodeThread(h, out exit);
        Log("done: wait result " + r + ", thread exit code 0x" + exit.ToString("X"));
        return 0;
    }
}
