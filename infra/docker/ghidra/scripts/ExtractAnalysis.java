
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class ExtractAnalysis extends GhidraScript {

    private String escape(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 32) {
                        b.append(String.format("\\u%04x", (int)c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }

    private String quote(String s) {
        return "\"" + escape(s) + "\"";
    }

    private String sha256() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        File f = new File(currentProgram.getExecutablePath());

        if (!f.isFile()) return "";

        try (java.io.FileInputStream in =
                 new java.io.FileInputStream(f)) {
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) {
                md.update(buffer, 0, n);
            }
        }

        StringBuilder hex = new StringBuilder();
        for (byte b : md.digest()) {
            hex.append(String.format("%02x", b & 0xff));
        }
        return hex.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String output = args.length > 0
            ? args[0]
            : "/analysis/output/analysis.json";

        File out = new File(output);
        File parent = out.getParentFile();
        if (parent != null) parent.mkdirs();

        StringBuilder json = new StringBuilder();

        json.append("{\n");
        json.append("  \"filename\": ")
            .append(quote(currentProgram.getName())).append(",\n");
        json.append("  \"format\": ")
            .append(quote(currentProgram.getExecutableFormat()))
            .append(",\n");
        json.append("  \"architecture\": ")
            .append(quote(currentProgram.getLanguageID().toString()))
            .append(",\n");
        json.append("  \"sha256\": ")
            .append(quote(sha256())).append(",\n");

        json.append("  \"functions\": [\n");
        FunctionIterator functions =
            currentProgram.getFunctionManager().getFunctions(true);

        int count = 0;
        while (functions.hasNext() && count < 1000) {
            monitor.checkCancelled();
            Function f = functions.next();

            if (count > 0) json.append(",\n");

            json.append("    {\"name\": ")
                .append(quote(f.getName()))
                .append(", \"address\": ")
                .append(quote(f.getEntryPoint().toString()))
                .append("}");

            count++;
        }
        json.append("\n  ],\n");

        json.append("  \"strings\": [\n");
        DataIterator data =
            currentProgram.getListing().getDefinedData(true);

        int stringCount = 0;
        while (data.hasNext() && stringCount < 1000) {
            monitor.checkCancelled();
            Data d = data.next();

            if (!d.hasStringValue()) continue;

            Object value = d.getValue();
            if (value == null) continue;

            if (stringCount > 0) json.append(",\n");
            json.append("    ").append(quote(value.toString()));
            stringCount++;
        }

        json.append("\n  ],\n");
        json.append("  \"function_count_exported\": ")
            .append(count).append(",\n");
        json.append("  \"string_count_exported\": ")
            .append(stringCount).append("\n");
        json.append("}\n");

        try (Writer writer = new OutputStreamWriter(
                new FileOutputStream(out), StandardCharsets.UTF_8)) {
            writer.write(json.toString());
        }

        println("Analysis exported to: " + output);
    }
}
