// Fast prep for large iRISC blobs (e.g. MAIN_CODE, ~1M instructions):
// disassemble the whole initialized range in ONE DisassembleCommand (no
// flow-following — iRISC is fixed 4-byte), then create functions at call
// targets. analyzeHeadless saves afterward.
//@category iRISC

import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

import java.util.TreeSet;

public class IriscPrepFast extends GhidraScript {
    @Override
    public void run() throws Exception {
        AddressSet all = new AddressSet();
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (blk.isInitialized()) all.addRange(blk.getStart(), blk.getEnd());
        }
        long t0 = System.currentTimeMillis();
        // single command: seed = whole range, restricted = whole range, no flow
        DisassembleCommand cmd = new DisassembleCommand(all, all, false);
        cmd.applyTo(currentProgram, monitor);
        long t1 = System.currentTimeMillis();

        int insns = 0;
        TreeSet<Address> starts = new TreeSet<>();
        starts.add(currentProgram.getMinAddress());
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            insns++;
            if (ins.getFlowType().isCall()) {
                for (Address t : ins.getFlows()) starts.add(t);
            }
        }
        long t2 = System.currentTimeMillis();
        int made = 0;
        for (Address s : starts) {
            if (getFunctionContaining(s) == null) {
                try { if (createFunction(s, null) != null) made++; } catch (Exception e) {}
            }
        }
        long t3 = System.currentTimeMillis();
        println(String.format("IriscPrepFast: %d insns, %d funcs (disasm %dms, scan %dms, funcs %dms)",
                insns, currentProgram.getFunctionManager().getFunctionCount(),
                t1 - t0, t2 - t1, t3 - t2));
    }
}
