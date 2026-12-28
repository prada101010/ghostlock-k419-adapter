package com.ghostlock.k419;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.util.Arrays;
import java.util.UUID;

/**
 * Runs inside a process spawned by the Shizuku server as shell (uid 2000,
 * u:r:shell:s0, Seccomp 0). perf_event_open -- needed by ghostlock for the
 * KASLR/perf leaks -- is available there.
 *
 * Two ways to run a command:
 *   run()   one-shot, returns the whole output. Used for the short setup
 *           commands (pm path, mkdir, chmod) where latency does not matter.
 *   start() the exploit. Output is appended to an in-memory buffer that the
 *           client reads with poll(offset) while the process is still alive,
 *           so the app shows the run as it happens.
 */
public class GhostLockService extends Binder {

    static final String DESCRIPTOR = "com.ghostlock.k419.IGhostLock";

    static final int TRANSACTION_run = 1;
    static final int TRANSACTION_writeChunk = 2;
    static final int TRANSACTION_start = 3;
    static final int TRANSACTION_poll = 4;
    static final int TRANSACTION_stop = 5;
    static final int TRANSACTION_termStart = 6;
    static final int TRANSACTION_termWrite = 7;
    static final int TRANSACTION_termPoll = 8;
    static final int OK = 0;
    static final int ERR = 1;
    static final int CHUNK_SIZE = 64 * 1024;
    static final String LOG_PATH = "/data/local/tmp/ghostlock-k419/last-run.log";
    static final String ROOT_READY = "/data/local/tmp/.ghostlock_root.ready";
    static final String ROOT_IN = "/data/local/tmp/.ghostlock_root.in";
    static final String ROOT_OUT = "/data/local/tmp/.ghostlock_root.out";

    private final Object streamLock = new Object();
    private final StringBuilder streamBuf = new StringBuilder();
    private volatile boolean streamRunning;
    private volatile int streamExit = -1;
    private volatile Process streamProcess;
    private long streamGeneration;
    private FileOutputStream streamFile;
    private final ShellSession shell = new ShellSession();
    private volatile RootSession rootShell;
    private final Object termLock = new Object();
    private final StringBuilder termBuf = new StringBuilder();
    private Process termProcess;
    private OutputStream termInput;
    private RandomAccessFile termRootInput;
    private InputStream termReader;
    private long termGeneration;
    private volatile String termMode = "";

    public GhostLockService() {
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        if (code == TRANSACTION_run) {
            data.enforceInterface(DESCRIPTOR);
            String command = data.readString();

            String out;
            int rc;
            try {
                out = runCommand(command);
                rc = OK;
            } catch (Throwable t) {
                out = "ghostlock: " + t;
                rc = ERR;
            }
            return reply(reply, rc, out);
        }

        if (code == TRANSACTION_writeChunk) {
            data.enforceInterface(DESCRIPTOR);
            String path = data.readString();
            long offset = data.readLong();
            byte[] chunk = data.createByteArray();

            String out;
            int rc;
            try {
                try (RandomAccessFile raf = new RandomAccessFile(path, "rw")) {
                    raf.seek(offset);
                    raf.write(chunk);
                }
                out = path + "@" + offset + " +" + chunk.length;
                rc = OK;
            } catch (Throwable t) {
                out = "ghostlock: " + t;
                rc = ERR;
            }
            return reply(reply, rc, out);
        }

        if (code == TRANSACTION_start) {
            data.enforceInterface(DESCRIPTOR);
            String command = data.readString();
            int rc = startStream(command);
            return reply(reply, rc, rc == OK ? "started" : "a command is already running");
        }

        if (code == TRANSACTION_poll) {
            data.enforceInterface(DESCRIPTOR);
            long offset = data.readLong();
            String delta;
            boolean running;
            int exit;
            synchronized (streamLock) {
                int len = streamBuf.length();
                if (offset < 0 || offset > len) offset = 0;
                delta = streamBuf.substring((int) offset);
                running = streamRunning;
                exit = streamExit;
            }
            if (reply != null) {
                reply.writeNoException();
                reply.writeString(delta);
                reply.writeInt(running ? 1 : 0);
                reply.writeInt(exit);
            }
            return true;
        }

        if (code == TRANSACTION_stop) {
            data.enforceInterface(DESCRIPTOR);
            boolean killed = stopStream();
            return reply(reply, OK, killed ? "stopped" : "nothing running");
        }

        if (code == TRANSACTION_termStart) {
            data.enforceInterface(DESCRIPTOR);
            String mode;
            try {
                mode = startTerminal();
            } catch (Throwable t) {
                return reply(reply, ERR, "ghostlock: " + t);
            }
            return reply(reply, OK, mode);
        }

        if (code == TRANSACTION_termWrite) {
            data.enforceInterface(DESCRIPTOR);
            byte[] bytes = data.createByteArray();
            try {
                writeTerminal(bytes);
            } catch (Throwable t) {
                return reply(reply, ERR, "ghostlock: " + t);
            }
            return reply(reply, OK, "");
        }

        if (code == TRANSACTION_termPoll) {
            data.enforceInterface(DESCRIPTOR);
            long offset = data.readLong();
            String delta;
            synchronized (termLock) {
                int len = termBuf.length();
                if (offset < 0 || offset > len) offset = 0;
                delta = termBuf.substring((int) offset);
            }
            if (reply != null) {
                reply.writeNoException();
                reply.writeString(delta);
            }
            return true;
        }

        return super.onTransact(code, data, reply, flags);
    }

    private boolean reply(Parcel reply, int rc, String out) {
        if (reply != null) {
            reply.writeNoException();
            reply.writeInt(rc);
            reply.writeString(out);
        }
        return true;
    }

    private String runCommand(String command) throws Exception {
        if ("__ghostlock_connect_root__".equals(command)) {
            return connectRootShell(40);
        }
        RootSession root = rootShell;
        if (root == null && rootReady()) {
            try { connectRootShell(1); root = rootShell; } catch (Exception ignored) { }
        }
        if (root != null) return root.run(command);
        return shell.run(command);
    }

    private boolean rootReady() {
        File file = new File(ROOT_READY);
        if (!file.exists()) return false;
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[64];
            int n = in.read(buf);
            if (n <= 0) return false;
            String text = new String(buf, 0, n, "UTF-8").trim();
            if (text.isEmpty()) return false;
            String first = text.split("\\s+")[0];
            long pid = Long.parseLong(first);
            return pid > 0 && new File("/proc/" + pid).exists();
        } catch (Exception e) {
            return false;
        }
    }

    private String connectRootShell(int attempts) throws Exception {
        Exception last = null;
        for (int i = 0; i < attempts; i++) {
            RootSession root = rootShell;
            if (root != null) {
                try {
                    String identity = root.run("id");
                    if (identity.contains("uid=0(")) return identity;
                    last = new IllegalStateException("root shell is not uid 0: " + identity.trim());
                } catch (Exception e) {
                    last = e;
                }
                root.close();
                rootShell = null;
            } else if (rootReady()) {
                RootSession candidate = null;
                try {
                    candidate = new RootSession(ROOT_IN, ROOT_OUT);
                    String identity = candidate.run("id");
                    if (!identity.contains("uid=0(")) {
                        throw new IllegalStateException("root shell is not uid 0: " + identity.trim());
                    }
                    rootShell = candidate;
                    return identity;
                } catch (Exception e) {
                    last = e;
                    if (candidate != null) candidate.close();
                }
            }
            if (i + 1 < attempts) Thread.sleep(250L);
        }
        throw last == null ? new IllegalStateException("root shell is unavailable") : last;
    }

    private static final class ShellSession {
        private final Object lock = new Object();
        private Process process;
        private OutputStream input;
        private BufferedReader output;

        ShellSession() {
            try {
                start();
            } catch (Exception ignored) {
            }
        }

        private void start() throws Exception {
            process = new ProcessBuilder("/system/bin/sh")
                    .redirectErrorStream(true).start();
            input = process.getOutputStream();
            output = new BufferedReader(new InputStreamReader(process.getInputStream(), "UTF-8"));
        }

        String run(String command) throws Exception {
            synchronized (lock) {
                if (process == null || !process.isAlive()) start();
                String marker = "__GHOSTLOCK_DONE_" + UUID.randomUUID().toString().replace("-", "") + "__";
                input.write((command + "\nprintf '%s\\n' '" + marker + "'\n").getBytes("UTF-8"));
                input.flush();
                StringBuilder result = new StringBuilder();
                String line;
                while ((line = output.readLine()) != null) {
                    if (marker.equals(line)) return result.toString();
                    result.append(line).append('\n');
                }
                throw new IllegalStateException("shell session ended");
            }
        }
    }

    private static final class RootSession {
        private final Object lock = new Object();
        private RandomAccessFile input;
        private RandomAccessFile output;
        private BufferedReader reader;

        RootSession(String inputPath, String outputPath) throws Exception {
            try {
                /* O_RDWR never blocks on a FIFO and does not depend on su. */
                input = new RandomAccessFile(inputPath, "rw");
                output = new RandomAccessFile(outputPath, "rw");
                reader = new BufferedReader(new InputStreamReader(
                        new FileInputStream(output.getFD()), "UTF-8"));
            } catch (Exception e) {
                close();
                throw e;
            }
        }

        String run(String command) throws Exception {
            synchronized (lock) {
                String marker = "__GHOSTLOCK_ROOT_DONE_" + UUID.randomUUID().toString().replace("-", "") + "__";
                input.write((command + "\nprintf '%s\\n' '" + marker + "'\n").getBytes("UTF-8"));
                StringBuilder result = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    if (marker.equals(line)) return result.toString();
                    result.append(line).append('\n');
                }
                throw new IllegalStateException("root shell session ended");
            }
        }

        void close() {
            if (reader != null) try { reader.close(); } catch (Exception ignored) { }
            if (input != null) try { input.close(); } catch (Exception ignored) { }
            if (output != null) try { output.close(); } catch (Exception ignored) { }
        }
    }

    private String startTerminal() throws Exception {
        final long gen;
        final InputStream reader;
        final boolean rootMode;
        synchronized (termLock) {
            closeTerminalLocked();
            gen = ++termGeneration;
            termBuf.setLength(0);
            if (rootShell == null && rootReady()) {
                try { connectRootShell(1); } catch (Exception ignored) { }
            }
            if (rootShell != null) {
                RandomAccessFile in = new RandomAccessFile(ROOT_IN, "rw");
                RandomAccessFile out = new RandomAccessFile(ROOT_OUT, "rw");
                termRootInput = in;
                reader = new FileInputStream(out.getFD());
                rootMode = true;
            } else {
                ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-i");
                pb.redirectErrorStream(true);
                pb.environment().put("PS1", "$ ");
                termProcess = pb.start();
                termInput = termProcess.getOutputStream();
                reader = termProcess.getInputStream();
                rootMode = false;
            }
            termReader = reader;
            termMode = rootMode ? "root" : "shell";
        }
        Thread t = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream in = reader) {
                while (true) {
                    int n = in.read(buf);
                    if (n <= 0) break;
                    String text = new String(buf, 0, n, "UTF-8");
                    synchronized (termLock) {
                        if (gen == termGeneration) termBuf.append(text);
                    }
                }
            } catch (Exception ignored) { }
        }, "ghostlock-term");
        t.setDaemon(true);
        t.start();
        return termMode;
    }

    private void writeTerminal(byte[] bytes) throws Exception {
        synchronized (termLock) {
            if (termRootInput != null) {
                termRootInput.write(bytes);
            } else if (termInput != null) {
                termInput.write(bytes);
                termInput.flush();
            } else {
                throw new IllegalStateException("terminal not started");
            }
        }
    }

    private void closeTerminalLocked() {
        termGeneration++;
        if (termProcess != null) {
            termProcess.destroyForcibly();
            termProcess = null;
        }
        termInput = null;
        if (termRootInput != null) {
            try { termRootInput.close(); } catch (Exception ignored) { }
            termRootInput = null;
        }
        if (termReader != null) {
            try { termReader.close(); } catch (Exception ignored) { }
            termReader = null;
        }
    }

    private boolean stopStream() {
        Process p = streamProcess;
        if (p == null) return false;
        appendStream("\n[stopped]\n");
        p.destroyForcibly();
        streamProcess = null;
        synchronized (streamLock) {
            streamGeneration++;
            streamRunning = false;
            streamExit = 143;
            closeStreamFileLocked();
        }
        return true;
    }

    private int startStream(String command) {
        long gen;
        synchronized (streamLock) {
            if (streamRunning) return ERR;
            try {
                closeStreamFileLocked();
                File log = new File(LOG_PATH);
                File parent = log.getParentFile();
                if (parent == null || (!parent.isDirectory() && !parent.mkdirs())) return ERR;
                streamFile = new FileOutputStream(log, false);
                streamFile.write(("[log] " + LOG_PATH + "\n").getBytes("UTF-8"));
                streamFile.flush();
                streamFile.getFD().sync();
            } catch (Exception e) {
                closeStreamFileLocked();
                return ERR;
            }
            streamBuf.setLength(0);
            streamExit = -1;
            streamRunning = true;
            gen = ++streamGeneration;
        }
        Thread t = new Thread(() -> {
            Process p = null;
            int exit = -1;
            try {
                ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", "exec " + command);
                pb.redirectErrorStream(true);
                p = pb.start();
                streamProcess = p;
                try (InputStream in = p.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        appendStream(gen, new String(buf, 0, n));
                    }
                }
                exit = p.waitFor();
            } catch (Throwable e) {
                appendStream(gen, "ghostlock: " + e + "\n");
            } finally {
                if (streamProcess == p) streamProcess = null;
                synchronized (streamLock) {
                    if (gen == streamGeneration) {
                        streamRunning = false;
                        streamExit = exit;
                        closeStreamFileLocked();
                    }
                }
            }
        }, "ghostlock-run");
        t.setDaemon(true);
        t.start();
        return OK;
    }

    private void closeStreamFileLocked() {
        if (streamFile == null) return;
        try {
            streamFile.flush();
            streamFile.getFD().sync();
        } catch (Exception ignored) {
        }
        try {
            streamFile.close();
        } catch (Exception ignored) {
        }
        streamFile = null;
    }

    private void appendStream(String text) {
        synchronized (streamLock) {
            appendStreamLocked(streamGeneration, text);
        }
    }

    private void appendStream(long gen, String text) {
        synchronized (streamLock) {
            appendStreamLocked(gen, text);
        }
    }

    private void appendStreamLocked(long gen, String text) {
        if (gen != streamGeneration) return;
        streamBuf.append(text);
        if (streamFile != null) {
            try {
                streamFile.write(text.getBytes("UTF-8"));
                streamFile.flush();
                streamFile.getFD().sync();
            } catch (Exception e) {
                try { streamFile.close(); } catch (Exception ignored) {}
                streamFile = null;
                streamBuf.append("\n[log] disk write failed: ").append(e).append('\n');
            }
        }
    }

    /** Client-side handle on the binder Shizuku handed us. */
    static final class Proxy {
        private final IBinder remote;

        Proxy(IBinder remote) {
            this.remote = remote;
        }

        String run(String command) throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeString(command);
                remote.transact(TRANSACTION_run, data, reply, 0);
                reply.readException();
                int rc = reply.readInt();
                String out = reply.readString();
                if (rc != OK) throw new RemoteException(out == null ? "ghostlock error" : out);
                return out == null ? "" : out;
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        int start(String command) throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeString(command);
                remote.transact(TRANSACTION_start, data, reply, 0);
                reply.readException();
                return reply.readInt();
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        /** Returns new output since {@code offset}; the client adds it to its own offset. */
        Poll poll(long offset) throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeLong(offset);
                remote.transact(TRANSACTION_poll, data, reply, 0);
                reply.readException();
                String delta = reply.readString();
                boolean running = reply.readInt() != 0;
                int exit = reply.readInt();
                return new Poll(delta == null ? "" : delta, running, exit);
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        String stop() throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                remote.transact(TRANSACTION_stop, data, reply, 0);
                reply.readException();
                reply.readInt();
                return reply.readString();
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        String terminalStart() throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                remote.transact(TRANSACTION_termStart, data, reply, 0);
                reply.readException();
                int rc = reply.readInt();
                String out = reply.readString();
                if (rc != OK) throw new RemoteException(out == null ? "terminal error" : out);
                return out == null ? "shell" : out;
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        void terminalWrite(byte[] bytes) throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeByteArray(bytes);
                remote.transact(TRANSACTION_termWrite, data, reply, 0);
                reply.readException();
                int rc = reply.readInt();
                String out = reply.readString();
                if (rc != OK) throw new RemoteException(out == null ? "terminal write failed" : out);
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        String terminalPoll(long offset) throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeLong(offset);
                remote.transact(TRANSACTION_termPoll, data, reply, 0);
                reply.readException();
                String out = reply.readString();
                return out == null ? "" : out;
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        void writeFile(String path, byte[] bytes) throws RemoteException {
            run("rm -f " + path);
            for (int off = 0; off < bytes.length; off += CHUNK_SIZE) {
                int len = Math.min(CHUNK_SIZE, bytes.length - off);
                writeChunk(path, off, Arrays.copyOfRange(bytes, off, off + len));
            }
        }

        private void writeChunk(String path, long offset, byte[] chunk)
                throws RemoteException {
            Parcel data = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(DESCRIPTOR);
                data.writeString(path);
                data.writeLong(offset);
                data.writeByteArray(chunk);
                remote.transact(TRANSACTION_writeChunk, data, reply, 0);
                reply.readException();
                int rc = reply.readInt();
                String out = reply.readString();
                if (rc != OK) throw new RemoteException(out == null ? "write failed" : out);
            } finally {
                reply.recycle();
                data.recycle();
            }
        }
    }

    static final class Poll {
        final String delta;
        final boolean running;
        final int exit;

        Poll(String delta, boolean running, int exit) {
            this.delta = delta;
            this.running = running;
            this.exit = exit;
        }
    }
}
