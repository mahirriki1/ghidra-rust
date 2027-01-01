// Run only on the original tests/fixtures/sample.c PE in a disposable project.
// @category ghidra-rust
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.Path;

public class MigrationFixture extends GhidraScript {
    @Override protected void run() throws Exception {
        if (!currentProgram.getName().equals("sample.exe")) throw new IllegalStateException();
        if (getScriptArgs().length == 1) {
            Path dir = Path.of(getScriptArgs()[0]);
            currentProgram.getDomainFile().packFile(dir.resolve("fixture.gzf").toFile(), monitor);
            GhidraMigration.export(currentProgram, dir.resolve("expected.xml"), monitor);
            return;
        }

        Address entry = currentProgram.getMemory().getBlock(".text").getStart();
        Function f = getFunctionAt(entry);
        if (f == null) f = createFunction(entry, "fixtureStart");
        f.setName("fixtureStart", SourceType.USER_DEFINED);
        f.setCallingConvention("__fastcall");
        f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
        f.addParameter(new ParameterImpl("count", IntegerDataType.dataType, currentProgram),
            SourceType.USER_DEFINED);
        f.addLocalVariable(new LocalVariableImpl("result", IntegerDataType.dataType, -32,
            currentProgram), SourceType.USER_DEFINED);
        f.addTag("checked");
        setPlateComment(entry, "Review fixture");
        currentProgram.getBookmarkManager().setBookmark(entry, "Note", "Review", "Check count");
        currentProgram.getReferenceManager().addMemoryReference(entry, entry.add(8), RefType.DATA,
            SourceType.USER_DEFINED, -1);

        CategoryPath folder = new CategoryPath("/Demo/Library");
        StructureDataType record = new StructureDataType(folder, "PacketInfo", 0);
        record.add(IntegerDataType.dataType, "count", null);
        record.add(new ArrayDataType(ByteDataType.dataType, 4, 1), "bytes", null);
        currentProgram.getDataTypeManager().addDataType(record, DataTypeConflictHandler.DEFAULT_HANDLER);
    }
}
