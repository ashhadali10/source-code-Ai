// Ghidra headless post-script (engines/ghidra_engine.py): finds risky calls in a native library / executable.
// For every call to a listed import it decompiles the calling function, writes that C code to a file and records
// the line of the call. Calls whose risky argument is a fixed string literal (system("ls"), printf("x")) are skipped.
// Output: one JSON object per line in <outDir>/findings.jsonl
//@category Security
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class SecScanNative extends GhidraScript {

    // import name -> {rule id, kind}; kind: copy | exec | format(N = format argument index) | crypto | temp
    private static final Map<String, String[]> RULES = new LinkedHashMap<>();
    static {
        for (String n : new String[]{"strcpy", "strcat", "sprintf", "vsprintf", "stpcpy", "wcscpy", "wcscat"})
            RULES.put(n, new String[]{"native-unbounded-copy", "copy"});
        RULES.put("gets", new String[]{"native-gets", "copy"});
        for (String n : new String[]{"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"})
            RULES.put(n, new String[]{"native-command-execution", "exec"});
        RULES.put("printf", new String[]{"native-format-string", "format0"});
        RULES.put("syslog", new String[]{"native-format-string", "format1"});
        RULES.put("fprintf", new String[]{"native-format-string", "format1"});
        RULES.put("__android_log_print", new String[]{"native-format-string", "format2"});
        for (String n : new String[]{"MD5", "MD5_Init", "MD4", "MD4_Init", "DES_ecb_encrypt", "DES_ncbc_encrypt",
                "DES_set_key", "DES_set_key_unchecked", "RC4", "RC4_set_key", "EVP_md5", "EVP_md4", "EVP_rc4",
                "EVP_des_ecb", "EVP_des_cbc", "EVP_des_ede3_ecb", "EVP_aes_128_ecb", "EVP_aes_192_ecb", "EVP_aes_256_ecb",
                "AES_ecb_encrypt", "CC_MD5", "CC_MD4"})
            RULES.put(n, new String[]{"native-weak-crypto", "crypto"});
        for (String n : new String[]{"tmpnam", "tempnam", "mktemp"})
            RULES.put(n, new String[]{"native-insecure-temp-file", "temp"});
    }

    private final Map<Function, String[]> decompiled = new HashMap<>();
    private DecompInterface di;
    private File outDir;
    private int written = 0;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        outDir = new File(args.length > 0 ? args[0] : ".");
        outDir.mkdirs();
        int maxFindings = args.length > 1 ? Integer.parseInt(args[1]) : 200;
        di = new DecompInterface();
        di.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        List<String> lines = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Function ext : fm.getExternalFunctions()) {
            String name = ext.getName();
            String key = name.startsWith("_") && !RULES.containsKey(name) ? name.substring(1) : name;  // Mach-O "_strcpy"
            String[] rule = RULES.get(key);
            if (rule == null) continue;
            List<Address> targets = new ArrayList<>();
            targets.add(ext.getEntryPoint());
            Address[] thunks = ext.getFunctionThunkAddresses(true);
            if (thunks != null) targets.addAll(Arrays.asList(thunks));
            for (Address target : targets) {
                ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(target);
                while (it.hasNext() && !monitor.isCancelled()) {
                    Reference ref = it.next();
                    if (!ref.getReferenceType().isCall()) continue;
                    Function caller = fm.getFunctionContaining(ref.getFromAddress());
                    if (caller == null || caller.isThunk() || caller.isExternal()) continue;
                    String dedup = key + "@" + caller.getEntryPoint();
                    if (!seen.add(dedup)) continue;
                    String[] code = decompile(caller);
                    if (code == null) continue;
                    int line = findCallLine(code[0], name, key);
                    String callText = line > 0 ? code[0].split("\n", -1)[line - 1].trim() : "";
                    if (!risky(rule[1], callText, name, key)) continue;
                    lines.add(json(rule[0], key, caller.getName(), ref.getFromAddress().toString(), code[1], line, callText));
                    if (lines.size() >= maxFindings) break;
                }
            }
        }
        try (PrintWriter w = new PrintWriter(new File(outDir, "findings.jsonl"), StandardCharsets.UTF_8)) {
            for (String l : lines) w.println(l);
        }
        di.dispose();
        println("SecScanNative: " + lines.size() + " finding(s), " + written + " function(s) decompiled");
    }

    private String[] decompile(Function f) throws Exception {
        if (decompiled.containsKey(f)) return decompiled.get(f);
        DecompileResults res = di.decompileFunction(f, 60, monitor);
        String[] out = null;
        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
            String c = res.getDecompiledFunction().getC();
            String file = safe(f.getName()) + "_" + f.getEntryPoint().toString() + ".c";
            try (FileWriter w = new FileWriter(new File(outDir, file), StandardCharsets.UTF_8)) {
                w.write("/* Decompiled by Ghidra from " + currentProgram.getName() + " - function " + f.getName() +
                        " at " + f.getEntryPoint() + " (pseudo C, not the original source) */\n" + c);
            }
            written++;
            out = new String[]{"/*header*/\n" + c, file};
        }
        decompiled.put(f, out);
        return out;
    }

    private static int findCallLine(String code, String name, String key) {
        String[] ls = code.split("\n", -1);
        for (int i = 0; i < ls.length; i++) {
            String l = ls[i];
            if (l.matches(".*\\b(" + java.util.regex.Pattern.quote(name) + "|" + java.util.regex.Pattern.quote(key) + ")\\s*\\(.*")) return i + 1;
        }
        return 0;
    }

    // A call is reported unless its risky argument is a constant string literal.
    private static boolean risky(String kind, String callText, String name, String key) {
        if (kind.equals("copy") || kind.equals("crypto") || kind.equals("temp")) return true;
        String args = argsOf(callText, name, key);
        if (args == null) return true;
        List<String> a = splitArgs(args);
        if (kind.equals("exec")) {
            if (a.isEmpty()) return true;
            return !isLiteral(a.get(0)) || (key.startsWith("exec") && a.size() > 1 && !allLiteral(a.subList(1, a.size())));
        }
        if (kind.startsWith("format")) {
            int idx = kind.charAt(6) - '0';
            return a.size() > idx && !isLiteral(a.get(idx));
        }
        return true;
    }

    private static boolean allLiteral(List<String> xs) {
        for (String x : xs) if (!isLiteral(x) && !x.trim().matches("\\(.*\\)\\s*0x0|0|NULL|\\(char \\*\\)0x0")) return false;
        return true;
    }

    private static boolean isLiteral(String s) {
        s = s.trim().replaceAll("^\\([^()]*\\)\\s*", "");          // casts
        return s.startsWith("\"") || s.matches("&?s_\\w+");               // "text" or Ghidra string label s_text_00102000
    }

    private static String argsOf(String line, String name, String key) {
        int p = line.indexOf(name + "(");
        if (p < 0) p = line.indexOf(key + "(");
        if (p < 0) return null;
        int start = line.indexOf('(', p), depth = 0;
        for (int i = start; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return line.substring(start + 1, i);
        }
        return line.substring(start + 1);
    }

    private static List<String> splitArgs(String s) {
        List<String> out = new ArrayList<>();
        int depth = 0; boolean str = false; StringBuilder cur = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) str = !str;
            if (!str && (c == '(' || c == '[')) depth++;
            if (!str && (c == ')' || c == ']')) depth--;
            if (!str && depth == 0 && c == ',') { out.add(cur.toString().trim()); cur.setLength(0); continue; }
            cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString().trim());
        return out;
    }

    private static String safe(String s) { return s.replaceAll("[^A-Za-z0-9_.-]", "_"); }

    private static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }

    private static String json(String rule, String callee, String caller, String addr, String file, int line, String code) {
        return "{\"rule\":\"" + esc(rule) + "\",\"callee\":\"" + esc(callee) + "\",\"caller\":\"" + esc(caller) +
               "\",\"address\":\"" + esc(addr) + "\",\"c_file\":\"" + esc(file) + "\",\"line\":" + line +
               ",\"code\":\"" + esc(code) + "\"}";
    }
}
