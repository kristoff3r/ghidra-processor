// Verify newly-added iRISC instructions by decompiling small functions that
// use them. Linear-disassembles, creates functions at call targets, then runs
// the decompiler on the smallest function containing each target mnemonic.
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

import java.util.*;

public class IriscDecomp extends GhidraScript {

    private int opOf(Instruction ins) {
        try { return (ins.getBytes()[0] & 0xff) >> 2; } catch (Exception e) { return -1; }
    }

    @Override
    public void run() throws Exception {
        // 1. linear disassembly (fixed 4-byte instructions)
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (!blk.isInitialized()) continue;
            Address a = blk.getStart(), end = blk.getEnd();
            while (a.compareTo(end) <= 0) {
                if (getInstructionAt(a) == null) {
                    AddressSet one = new AddressSet(a, a.add(3));
                    new DisassembleCommand(one, one, false).applyTo(currentProgram, monitor);
                }
                Instruction ins = getInstructionAt(a);
                a = (ins == null) ? a.add(4) : ins.getMaxAddress().add(1);
            }
        }

        // 2. create functions at 0 and every call target
        Set<Address> starts = new TreeSet<>();
        starts.add(currentProgram.getMinAddress());
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            if (ins.getFlowType().isCall()) {
                for (Address t : ins.getFlows()) starts.add(t);
            }
        }
        for (Address s : starts) {
            if (getFunctionContaining(s) == null) {
                try { createFunction(s, null); } catch (Exception e) { /* ignore */ }
            }
        }
        println("functions created: " + currentProgram.getFunctionManager().getFunctionCount());

        // 3. for each target mnemonic, pick the SMALLEST function that contains it
        String[] wanted = { "subis", "shr64.r", "and@0x0d", "b.t.eq" };
        Map<String, Function> pick = new LinkedHashMap<>();
        Map<String, Long> pickSize = new HashMap<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String key = null;
            String m = ins.getMnemonicString();
            if (m.equals("subis")) key = "subis";
            else if (m.equals("shr64.r")) key = "shr64.r";
            else if (m.equals("b.t.eq")) key = "b.t.eq";
            else if (m.equals("and") && opOf(ins) == 0x0d) key = "and@0x0d";
            if (key == null) continue;
            Function f = getFunctionContaining(ins.getAddress());
            if (f == null) continue;
            long sz = f.getBody().getNumAddresses();
            if (sz < 4 || sz > 600) continue; // keep it readable
            if (!pick.containsKey(key) || sz < pickSize.get(key)) {
                pick.put(key, f);
                pickSize.put(key, sz);
            }
        }

        // 4. decompile the chosen functions
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);

        Set<Address> shown = new HashSet<>();
        for (Map.Entry<String, Function> e : pick.entrySet()) {
            Function f = e.getValue();
            StringBuilder sb = new StringBuilder();
            sb.append("\n########## verifies '").append(e.getKey()).append("' ##########\n");
            sb.append("function @ ").append(f.getEntryPoint())
              .append("  (").append(f.getBody().getNumAddresses()).append(" bytes)\n");
            if (!shown.add(f.getEntryPoint())) {
                sb.append("(already shown above)\n");
                print(sb.toString());
                continue;
            }
            DecompileResults res = di.decompileFunction(f, 60, monitor);
            if (res != null && res.decompileCompleted()) {
                sb.append(res.getDecompiledFunction().getC());
            } else {
                sb.append("decompile failed: ")
                  .append(res == null ? "null" : res.getErrorMessage()).append("\n");
            }
            print(sb.toString());
        }
        di.dispose();
        println("decomp verification done");
    }
}
