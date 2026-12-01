// ═══════════════════════════════════════════════════════════════════════════
// OlivettiGuard.cs — runs on the THIN CLIENT, where the REAL, physical
// "Olivetti IBM X24" printer is locally installed. Job: PRINT (by gating
// the actual device).
//
// SPLIT OF RESPONSIBILITY:
//   PrintQueueGuard (on TerminalServer)  -> VALIDATES
//   OlivettiGuard (here, thin client)     -> PRINTS (gates the real printer)
//
// TRANSPORT: a named pipe, NOT HTTP (HTTP is blocked in this environment).
// Windows named pipes support a remote form over SMB — a client on a
// different machine connects via \\<thin-client>\pipe\OlivettiGuardSignal
// — port 445, the same protocol already used for ordinary domain file
// sharing, rather than a new custom HTTP port. Everything else — all the
// validation and correlation logic below — is unchanged; only the signal
// transport is different. Simply connecting to the pipe IS the signal;
// no data is read from or written to it.
//
// Keeps the local printer PAUSED by default — default-deny, nothing can
// physically print. On receiving a pipe connection, records the signal.
// A separate sweep loop (unchanged) decides, based on real timing
// correlation, which job (if any) actually gets to print.
//
// CRITICAL FIX (kept from the HTTP version): pausing/resuming acts on the
// WHOLE QUEUE, not one specific job. If an unrelated job (someone
// printing from Notepad directly, or anything else) is ALSO sitting in
// the paused queue when a legitimate signal arrives, resuming would let
// BOTH print — confirmed by a real screenshot showing exactly this. The
// sweep loop only ever resumes once every non-correlating job has
// already been cancelled.
//
// WHY THE GATE LIVES HERE, NOT ON TERMINALSERVER: RDP-redirected printer
// objects on TerminalServer cannot be Paused/Resumed by any account
// (confirmed: AdministratePrinter denied) — they are ephemeral,
// session-scoped virtual objects, not real physical printers. THIS
// printer, on this machine, is the real, locally-installed one, and CAN
// be administered normally.
//
// SECURITY NOTE: the pipe only ever triggers RecordSignal() — it never
// receives or trusts any print DATA itself. All verification happens on
// TerminalServer, in PrintQueueGuard, before this is ever called. The
// pipe's ACL below restricts who may even connect to it.
//
// BUILD:
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF\System.Printing.dll" /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF\PresentationCore.dll" /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF\PresentationFramework.dll" /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF\WindowsBase.dll" OlivettiGuard.cs
//
// NO FIREWALL RULE OR URL RESERVATION NEEDED for the pipe itself — SMB
// (port 445) is standard between domain-joined machines. If it's
// genuinely closed here too, confirm with:
//   Test-NetConnection -ComputerName <thin-client> -Port 445
//
// TEST DIRECTLY FIRST:
//   C:\OlivettiGuard\OlivettiGuard.exe
//   type C:\OlivettiGuard\olivetti-guard.log
//
// Then from TerminalServer (or anywhere with network + SMB access), test
// the pipe is reachable — PowerShell can open it directly:
//   $p = new-object System.IO.Pipes.NamedPipeClientStream("<thin-client>", "OlivettiGuardSignal", [System.IO.Pipes.PipeDirection]::Out)
//   $p.Connect(3000); $p.Close()
// ═══════════════════════════════════════════════════════════════════════════

using System;
using System.IO;
using System.IO.Pipes;
using System.Printing;
using System.Threading;
using System.Diagnostics;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Net;
using System.Net.Sockets;

class OlivettiGuard
{
    static string ExeDir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName);
    static string LogPath = Path.Combine(ExeDir, "olivetti-guard.log");
    static string PauseFlagPath = Path.Combine(ExeDir, "PAUSE");

    // CONFIGURE: the LOCAL printer name on this thin client.
    const string PRINTER_NAME = "Olivetti IBM X24";

    // CONFIGURE: how long the queue stays resumed once a validated job
    // needs to flush, before automatically re-pausing. Should comfortably
    // cover one receipt's actual print time.
    const int RESUME_WINDOW_SECONDS = 15;

    // CONFIGURE: a job is only considered validated if it was FIRST SEEN
    // within this many seconds of an allow-print signal arriving (in
    // either direction — the signal can arrive slightly before or after
    // the job reaches the queue, same lag we've already seen with WMI
    // event delivery). This is what correctly matches THE RIGHT job to
    // a signal, instead of guessing "most recent" — which would pick an
    // unrelated later job over the actual legitimate earlier one.
    const int CORRELATION_WINDOW_SECONDS = 8;

    // CONFIGURE: any job older than this, and still not validated, gets
    // cancelled outright — independent of whether a signal ever arrives.
    // Without this, an unauthorized job would just wait indefinitely,
    // ready to ride along whenever the queue next resumes for something
    // legitimate.
    const int MAX_JOB_AGE_SECONDS = 20;

    const int SWEEP_INTERVAL_MS = 1000;

    const string PIPE_NAME = "OlivettiGuardSignal";

    static DateTime resumedUntil = DateTime.MinValue; // guarded by queueLock below, not volatile — DateTime is a struct and volatile doesn't apply to it
    static DateTime earliestRepauseAt = DateTime.MinValue; // same lock
    static readonly object queueLock = new object();

    // CONFIGURE: minimum time the queue stays resumed once a validated job
    // is present, before it may be re-paused. Deliberately short: the queue
    // is re-paused as soon as the validated job has left it, rather than
    // idling open for the full RESUME_WINDOW_SECONDS. See the FIX note in
    // RunSweepLoop.
    const int MIN_RESUME_SECONDS = 2;

    // Allow-print signals received, and first-seen time for every job
    // currently being tracked. Both written from the listener thread, read
    // from the sweep thread — queueLock guards all of it.
    //
    // FIX (hole 1 -- signals were not consumed): a signal used to validate
    // ANY job first seen within +/- CORRELATION_WINDOW_SECONDS of it, and it
    // stayed usable forever. A user pressing Ctrl+P in Notepad within 8
    // seconds of a real receipt got validated by that same receipt's signal
    // and printed. One legitimate print is one signal is one job, so a
    // signal now BINDS to exactly one job id and is spent.
    class Signal
    {
        public DateTime At;
        public int BoundJobId; // -1 until claimed by a job
        public Signal(DateTime at) { At = at; BoundJobId = -1; }
    }

    static List<Signal> recentSignals = new List<Signal>();
    static Dictionary<int, DateTime> jobFirstSeenAt = new Dictionary<int, DateTime>();

    // Opens a FRESH PrintQueue connection every time it's called, rather
    // than sharing one instance across threads. System.Printing's
    // PrintQueue has thread affinity — an instance created on one thread
    // cannot be touched from another (confirmed: "The calling thread
    // cannot access this object because a different thread owns it").
    // The underlying printer itself has no problem being opened
    // concurrently from multiple threads; it's specifically the .NET
    // wrapper object that's thread-bound, so each caller gets its own.
    static PrintQueue OpenQueue()
    {
        PrintServer server = new PrintServer();
        return new PrintQueue(server, PRINTER_NAME, PrintSystemDesiredAccess.AdministratePrinter);
    }

    static void Main()
    {
        Log("OlivettiGuard starting on machine \"" + Environment.MachineName + "\" (" + GetLocalIpAddress() + "). Gating local printer \"" + PRINTER_NAME + "\".");

        try
        {
            PrintQueue queue = OpenQueue();
            queue.Refresh();
            if (!queue.IsPaused)
            {
                queue.Pause();
                Log("Paused \"" + PRINTER_NAME + "\" -- default-deny until a valid signal arrives.");
            }
            else
            {
                Log("\"" + PRINTER_NAME + "\" already paused.");
            }
        }
        catch (Exception ex)
        {
            Log("FATAL: could not open/pause \"" + PRINTER_NAME + "\": " + ex.Message);
            return;
        }

        Thread listenerThread = new Thread(RunListener);
        listenerThread.IsBackground = true;
        listenerThread.Start();

        Thread sweepThread = new Thread(RunSweepLoop);
        sweepThread.IsBackground = true;
        sweepThread.Start();

        Log("Listening for allow-print signals on named pipe \"" + PIPE_NAME + "\".");

        // Block forever — this is the console app's main thread.
        while (true) Thread.Sleep(1000);
    }

    // Named pipe server — a client connecting to this pipe (from
    // TerminalServer, over SMB, port 445) IS the signal itself. No data is
    // read or written; RecordSignal() fires the instant a connection is
    // accepted. PrintQueueGuard on TerminalServer already decided this
    // before ever connecting — this side trusts nothing beyond "someone
    // connected."
    static void RunListener()
    {
        // Explicit permissions — without this, a NamedPipeServerStream's
        // default ACL may only allow the SAME account (or local admins)
        // to connect, which would silently reject the remote connection
        // from whichever account PrintQueueGuard runs as on TerminalServer.
        // "Authenticated Users" covers any genuinely logged-in domain or
        // local account, excluding anonymous — narrower than Everyone,
        // broad enough that this isn't account-specific and fragile.
        PipeSecurity pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        while (true)
        {
            try
            {
                using (NamedPipeServerStream server = new NamedPipeServerStream(
                    PIPE_NAME, PipeDirection.In, 4, PipeTransmissionMode.Byte,
                    PipeOptions.None, 0, 0, pipeSecurity))
                {
                    server.WaitForConnection(); // blocks until a client connects
                    RecordSignal();
                    server.Disconnect();
                }
            }
            catch (Exception ex)
            {
                Log("Listener error: " + ex.Message);
                Thread.Sleep(500); // avoid a tight loop if something's genuinely wrong
            }
        }
    }

    // The listener's only job now: record that a signal arrived. All the
    // actual decision-making (which job, if any, gets to print) happens
    // in the sweep loop below, which has the full picture of every job
    // AND every signal, not just a single request in isolation.
    static void RecordSignal()
    {
        if (File.Exists(PauseFlagPath))
        {
            Log("Signal received but emergency PAUSE file present -- ignoring, staying paused.");
            return;
        }

        lock (queueLock)
        {
            recentSignals.Add(new Signal(DateTime.Now));
        }
        Log("Signal recorded (unbound -- will be claimed by exactly one job).");
    }

    // Runs continuously. This is where every real decision happens:
    //   - which jobs correlate with a real signal (validated)
    //   - which jobs are unrelated and must be cancelled BEFORE any resume
    //   - which stale jobs get cancelled outright after too long unresolved
    //   - whether the queue should be resumed or re-paused right now
    static void RunSweepLoop()
    {
        while (true)
        {
            try
            {
                lock (queueLock)
                {
                    PrintQueue queue = OpenQueue(); // fresh connection, owned by THIS thread
                    queue.Refresh();

                    DateTime now = DateTime.Now;

                    // Prune signals old enough that no job could still
                    // correlate with them. A spent signal is kept until it
                    // ages out, so it can never be reused.
                    recentSignals.RemoveAll(s => (now - s.At).TotalSeconds > CORRELATION_WINDOW_SECONDS + MAX_JOB_AGE_SECONDS);

                    List<PrintSystemJobInfo> jobs = new List<PrintSystemJobInfo>();
                    foreach (PrintSystemJobInfo job in queue.GetPrintJobInfoCollection())
                    {
                        jobs.Add(job);
                    }

                    // Pass 1 — record first-seen for anything new, so the
                    // binding pass below can order jobs deterministically.
                    HashSet<int> present = new HashSet<int>();
                    foreach (PrintSystemJobInfo job in jobs)
                    {
                        int id = job.JobIdentifier;
                        present.Add(id);
                        if (!jobFirstSeenAt.ContainsKey(id)) jobFirstSeenAt[id] = now;
                    }

                    // Oldest-first, so when two jobs are both inside one
                    // signal's window the EARLIER one claims it. Matches the
                    // real order of events; without it, binding order would
                    // depend on however the spooler happened to enumerate.
                    jobs.Sort(delegate(PrintSystemJobInfo a, PrintSystemJobInfo b)
                    {
                        return jobFirstSeenAt[a.JobIdentifier].CompareTo(jobFirstSeenAt[b.JobIdentifier]);
                    });

                    // Pass 2 — bind signals to jobs, one to one.
                    HashSet<int> validatedIds = new HashSet<int>();
                    List<PrintSystemJobInfo> toCancel = new List<PrintSystemJobInfo>();

                    foreach (PrintSystemJobInfo job in jobs)
                    {
                        int id = job.JobIdentifier;
                        DateTime firstSeen = jobFirstSeenAt[id];

                        if (TryClaimSignal(id, firstSeen))
                        {
                            validatedIds.Add(id);
                        }
                        else if ((now - firstSeen).TotalSeconds > MAX_JOB_AGE_SECONDS)
                        {
                            toCancel.Add(job); // stale — never claimed a signal
                        }
                        // else: still inside its own grace window, undecided
                        // — left alone unless we resume this cycle (below).
                    }

                    bool anyValidated = validatedIds.Count > 0;

                    // If we're about to resume for a validated job, ANY
                    // other, still-pending-but-unvalidated job must be
                    // cancelled too — otherwise resuming the whole queue
                    // would let it ride along, which is exactly the gap
                    // that let an unrelated Notepad job sit alongside a
                    // real receipt in the same paused queue.
                    if (anyValidated)
                    {
                        foreach (PrintSystemJobInfo job in jobs)
                        {
                            if (!validatedIds.Contains(job.JobIdentifier) && !toCancel.Contains(job))
                            {
                                toCancel.Add(job);
                            }
                        }
                    }

                    foreach (PrintSystemJobInfo job in toCancel)
                    {
                        try
                        {
                            Log("Cancelling job " + job.JobIdentifier + " (\"" + job.JobName + "\", owner " + job.Submitter + ") -- does not correlate with any verified signal.");
                            job.Cancel();
                        }
                        catch (Exception ex)
                        {
                            Log("Could not cancel job " + job.JobIdentifier + ": " + ex.Message);
                        }
                    }

                    // FIX (hole 2 -- the queue idled open for 15 seconds):
                    // it used to stay resumed for the whole
                    // RESUME_WINDOW_SECONDS after a validated job, so a job
                    // submitted during that window printed instantly, before
                    // the next sweep could cancel it. The window is now a
                    // hard CAP, not a duration: once no validated job remains
                    // in the queue, re-pause immediately (after
                    // MIN_RESUME_SECONDS, so a job that momentarily vanishes
                    // from enumeration mid-render isn't cut off).
                    if (anyValidated)
                    {
                        if (queue.IsPaused)
                        {
                            queue.Resume();
                            Log("Resumed \"" + PRINTER_NAME + "\" -- validated job(s) present: " + JoinIds(validatedIds) + ".");
                        }
                        earliestRepauseAt = now.AddSeconds(MIN_RESUME_SECONDS);
                        resumedUntil = now.AddSeconds(RESUME_WINDOW_SECONDS);
                    }
                    else if (resumedUntil != DateTime.MinValue
                             && (now >= earliestRepauseAt || now > resumedUntil))
                    {
                        if (!queue.IsPaused)
                        {
                            queue.Pause();
                            Log("Validated job cleared the queue -- re-paused \"" + PRINTER_NAME + "\".");
                        }
                        resumedUntil = DateTime.MinValue;
                        earliestRepauseAt = DateTime.MinValue;
                    }

                    // Stop tracking jobs no longer in the queue at all.
                    List<int> gone = new List<int>();
                    foreach (int id in jobFirstSeenAt.Keys)
                    {
                        if (!present.Contains(id)) gone.Add(id);
                    }
                    foreach (int id in gone) jobFirstSeenAt.Remove(id);
                }
            }
            catch (Exception ex)
            {
                Log("RunSweepLoop error: " + ex.Message);
            }
            Thread.Sleep(SWEEP_INTERVAL_MS);
        }
    }

    // A job is validated if it already owns a signal, or can claim a
    // still-unbound one within CORRELATION_WINDOW_SECONDS of when the job
    // was first seen — in EITHER direction, since a signal can arrive
    // slightly before or after the job reaches the queue.
    //
    // Claiming is permanent: that signal is spent and cannot validate a
    // second job. Where several unbound signals are eligible, the closest in
    // time is taken, so genuinely concurrent receipts pair up correctly
    // instead of one job eating a signal meant for another.
    //
    // Caller must hold queueLock.
    static bool TryClaimSignal(int jobId, DateTime jobFirstSeen)
    {
        foreach (Signal s in recentSignals)
        {
            if (s.BoundJobId == jobId) return true; // already ours
        }

        Signal best = null;
        double bestDelta = double.MaxValue;

        foreach (Signal s in recentSignals)
        {
            if (s.BoundJobId != -1) continue; // spent
            double delta = Math.Abs((s.At - jobFirstSeen).TotalSeconds);
            if (delta <= CORRELATION_WINDOW_SECONDS && delta < bestDelta)
            {
                best = s;
                bestDelta = delta;
            }
        }

        if (best != null)
        {
            best.BoundJobId = jobId;
            Log("Job " + jobId + " claimed the signal from " + best.At.ToString("HH:mm:ss")
                + " (" + bestDelta.ToString("0.0") + "s apart). That signal is now spent.");
            return true;
        }

        return false;
    }

    static string JoinIds(HashSet<int> ids)
    {
        List<string> parts = new List<string>();
        foreach (int id in ids) parts.Add(id.ToString());
        return string.Join(", ", parts.ToArray());
    }

    // This machine's own IPv4 address, determined automatically — the
    // whole point being that across 13,000 thin clients, every single
    // one's log clearly identifies itself, with no manual bookkeeping.
    static string GetLocalIpAddress()
    {
        try
        {
            string hostName = Dns.GetHostName();
            IPHostEntry hostEntry = Dns.GetHostEntry(hostName);
            foreach (IPAddress ip in hostEntry.AddressList)
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    return ip.ToString();
                }
            }
            return "no IPv4 address found";
        }
        catch (Exception ex)
        {
            return "could not determine: " + ex.Message;
        }
    }

    static void Log(string msg)
    {
        string line = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + msg;
        try { File.AppendAllText(LogPath, line + Environment.NewLine); } catch { }
    }
}
