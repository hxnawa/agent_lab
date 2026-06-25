// ExportStaticFacts.java
// Ghidra headless post-script. Writes static facts as JSON for the Agent.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class ExportStaticFacts extends GhidraScript {
    private static final List<String> SINK_TOKENS = Arrays.asList(
        "strcpy", "fgets", "strlen", "strcspn", "snprintf", "malloc", "free", "fputs"
    );

    private String q(String s) {
        if (s == null) {
            return "\"\"";
        }
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"";
    }

    private String addr(Address a) {
        return a == null ? "" : "0x" + a.toString();
    }

    private String instJson(Instruction inst) {
        return "{\"address\":" + q(addr(inst.getAddress())) +
            ",\"text\":" + q(inst.toString()) + "}";
    }

    private String windowJson(Address start, int count) {
        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(start, true);
        List<String> rows = new ArrayList<>();
        int n = 0;
        while (it.hasNext() && n < count) {
            rows.add(instJson(it.next()));
            n++;
        }
        return "[" + String.join(",", rows) + "]";
    }

    private void addUnique(List<String> items, String value) {
        if (value == null || value.isEmpty()) {
            return;
        }
        for (String existing : items) {
            if (existing.equals(value)) {
                return;
            }
        }
        items.add(value);
    }

    private void addSymbolNames(List<String> items, Address address) {
        Symbol[] syms = currentProgram.getSymbolTable().getSymbols(address);
        for (Symbol sym : syms) {
            addUnique(items, sym.getName(true));
        }
    }

    private void addFunctionNames(List<String> items, Address address) {
        Function f = getFunctionAt(address);
        if (f == null) {
            return;
        }
        addUnique(items, f.getName());
        Function thunked = f.getThunkedFunction(true);
        if (thunked != null) {
            addUnique(items, thunked.getName());
        }

        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext() && n < 12) {
            Instruction inst = it.next();
            for (Reference ref : inst.getReferencesFrom()) {
                addSymbolNames(items, ref.getToAddress());
                Function refFunc = getFunctionAt(ref.getToAddress());
                if (refFunc != null) {
                    addUnique(items, refFunc.getName());
                }
            }
            n++;
        }
    }

    private String callTarget(Instruction inst) {
        List<String> parts = new ArrayList<>();
        for (Reference ref : inst.getReferencesFrom()) {
            addUnique(parts, addr(ref.getToAddress()));
            addSymbolNames(parts, ref.getToAddress());
            addFunctionNames(parts, ref.getToAddress());
        }
        if (parts.isEmpty()) {
            addUnique(parts, inst.toString());
        }
        return String.join(" ", parts);
    }

    private String aroundJson(Instruction center, int before, int after) {
        Listing listing = currentProgram.getListing();
        List<Instruction> rows = new ArrayList<>();
        Instruction cur = center;
        for (int i = 0; i < before; i++) {
            cur = listing.getInstructionBefore(cur.getAddress());
            if (cur == null) {
                break;
            }
            rows.add(0, cur);
        }
        rows.add(center);
        cur = center;
        for (int i = 0; i < after; i++) {
            cur = listing.getInstructionAfter(cur.getAddress());
            if (cur == null) {
                break;
            }
            rows.add(cur);
        }
        List<String> jsonRows = new ArrayList<>();
        for (Instruction inst : rows) {
            jsonRows.add(instJson(inst));
        }
        return "[" + String.join(",", jsonRows) + "]";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("output json path is required");
        }

        Listing listing = currentProgram.getListing();
        List<String> functions = new ArrayList<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        int fcount = 0;
        while (fit.hasNext() && fcount < 80) {
            Function f = fit.next();
            functions.add("{\"name\":" + q(f.getName()) +
                ",\"entry\":" + q(addr(f.getEntryPoint())) +
                ",\"body\":" + q(f.getBody().toString()) + "}");
            fcount++;
        }

        List<String> interestingCalls = new ArrayList<>();
        List<Instruction> interestingInstructions = new ArrayList<>();
        InstructionIterator iit = listing.getInstructions(true);
        while (iit.hasNext()) {
            Instruction inst = iit.next();
            String text = inst.toString();
            String lower = text.toLowerCase();
            boolean interesting = "CALL".equalsIgnoreCase(inst.getMnemonicString());
            if (interesting) {
                String target = callTarget(inst);
                String lowTarget = target.toLowerCase();
                for (String token : SINK_TOKENS) {
                    if (lower.contains(token) || lowTarget.contains(token)) {
                        interestingCalls.add("{\"address\":" + q(addr(inst.getAddress())) +
                            ",\"instruction\":" + q(text) +
                            ",\"target\":" + q(target) + "}");
                        interestingInstructions.add(inst);
                        break;
                    }
                }
            }
        }

        List<String> windows = new ArrayList<>();
        List<String> seenFunctionEntries = new ArrayList<>();
        for (Instruction inst : interestingInstructions) {
            Function f = getFunctionContaining(inst.getAddress());
            if (f != null) {
                String entry = addr(f.getEntryPoint());
                if (!seenFunctionEntries.contains(entry)) {
                    seenFunctionEntries.add(entry);
                    windows.add("{\"kind\":\"function\",\"start\":" + q(entry) +
                        ",\"instructions\":" + windowJson(f.getEntryPoint(), 90) + "}");
                }
            }
            windows.add("{\"kind\":\"call_context\",\"start\":" + q(addr(inst.getAddress())) +
                ",\"instructions\":" + aroundJson(inst, 12, 10) + "}");
            if (windows.size() >= 10) {
                break;
            }
        }

        try (PrintWriter pw = new PrintWriter(new FileWriter(args[0]))) {
            pw.println("{");
            pw.println("  \"program\": " + q(currentProgram.getName()) + ",");
            pw.println("  \"language\": " + q(currentProgram.getLanguageID().toString()) + ",");
            pw.println("  \"image_base\": " + q(addr(currentProgram.getImageBase())) + ",");
            pw.println("  \"functions\": [" + String.join(",", functions) + "],");
            pw.println("  \"interesting_calls\": [" + String.join(",", interestingCalls) + "],");
            pw.println("  \"windows\": [" + String.join(",", windows) + "]");
            pw.println("}");
        }
    }
}
