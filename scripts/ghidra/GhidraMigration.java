// Export a bounded migration document for the current program, or run as the
// optional ghidra-rust helper against a private copy of a local database.
// @category ghidra-rust
import db.DBHandle;
import ghidra.GhidraApplicationLayout;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.viewer.listingpanel.PropertyBasedBackgroundColorModel;
import ghidra.framework.*;
import ghidra.framework.data.OpenMode;
import ghidra.framework.store.FolderItem;
import ghidra.framework.store.db.PackedDatabase;
import ghidra.framework.store.local.*;
import ghidra.program.database.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.xml.stream.*;

public class GhidraMigration extends GhidraScript {
    @Override protected void run() throws Exception {
        if (currentProgram == null) throw new IOException("Open a program first");
        Path out = askFile("New migration XML", "Export").toPath();
        export(currentProgram, out, monitor);
    }

    // Never load project tool state, scripts, repositories, links or user files.
    private static void list(LocalFileSystem fs, String folder, List<String> paths, int depth)
            throws Exception {
        if (depth > 16) throw new IOException("Too many folders");
        for (String name : fs.getItemNames(folder)) {
            checkName(name);
            FolderItem item = fs.getItem(folder, name);
            if (ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(item.getContentType())) {
                if (paths.size() >= 512) throw new IOException("Program limit");
                paths.add(folder.equals("/") ? folder + name : folder + "/" + name);
            }
        }
        for (String child : fs.getFolderNames(folder)) {
            checkName(child);
            list(fs, folder.equals("/") ? folder + child : folder + "/" + child, paths, depth+1);
        }
    }

    private static void checkName(String name) throws IOException {
        if (name.isBlank() || name.length()>255 || name.equals(".") || name.equals("..") ||
                name.contains("/") || name.contains("\\") || name.chars().anyMatch(Character::isISOControl))
            throw new IOException("Invalid database name");
    }

    static void initialize(File install) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(install),
            new HeadlessGhidraApplicationConfiguration());
    }

    public static void main(String[] args) {
        try {
            initialize(new File(args[0]));
            convert(args[1]);
            System.exit(0);
        } catch (Throwable e) {
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void convert(String mode) throws Exception {
        Object owner = new Object();
        TaskMonitor task = TaskMonitor.DUMMY;
        LocalFileSystem fs = null;
        Program program = null;
        try {
            if (mode.equals("packed")) {
                File file = new File("program.gzf");
                ItemDeserializer item = new ItemDeserializer(file);
                try {
                    if (!ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(item.getContentType()) ||
                            item.getLength() <= 0 || item.getLength() > 536870912L)
                        throw new IOException("Invalid packed program or database over 512 MiB");
                } finally { item.dispose(); }
                PackedDatabase db = PackedDatabase.getPackedDatabase(file, true, task);
                DBHandle handle = db.open(task);
                try { program = new ProgramDB(handle, OpenMode.IMMUTABLE, task, owner); }
                finally { if (program == null) handle.close(); }
            } else {
                fs = LocalFileSystem.getLocalFileSystem(new File("idata").getAbsolutePath(),
                    false, false, true, false);
                List<String> paths = new ArrayList<>();
                list(fs, "/", paths, 0);
                Collections.sort(paths);
                if (mode.equals("list")) {
                    Files.write(Path.of("programs.txt"), paths, StandardOpenOption.CREATE_NEW);
                    return;
                }
                String path = paths.get(Integer.parseInt(mode));
                int sep = path.lastIndexOf('/');
                FolderItem item = fs.getItem(sep == 0 ? "/" : path.substring(0, sep),
                    path.substring(sep+1));
                program = new ProgramContentHandler().getImmutableObject(item, owner,
                    FolderItem.LATEST_VERSION, -1, task);
            }
            export(program, Path.of("result.xml"), task);
        } finally {
            if (program != null) program.release(owner);
            if (fs != null) fs.dispose();
        }
    }

    static void export(Program program, Path path, TaskMonitor task) throws Exception {
        String digest = program.getExecutableSHA256();
        if (digest == null || !digest.matches("[0-9a-fA-F]{64}"))
            throw new IOException("Program lacks a recorded executable SHA-256");
        // Bound the complete output before creating a user-selected file.
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        OutputStream limited = new OutputStream() {
            public void write(int b) throws IOException {
                if (data.size() >= 16777216) throw new IOException("Migration exceeds 16 MiB");
                data.write(b);
            }
        };
        XMLStreamWriter xml = XMLOutputFactory.newFactory().createXMLStreamWriter(limited,"UTF-8");
        new Writer(xml, program, task).write(digest);
        xml.close();
        try (OutputStream out = Files.newOutputStream(path, StandardOpenOption.CREATE_NEW)) {
            data.writeTo(out);
        }
    }

    static class Writer {
        final XMLStreamWriter xml;
        final Program p;
        final TaskMonitor task;
        final AddressSpace space;
        int count;

        Writer(XMLStreamWriter xml, Program p, TaskMonitor task) {
            this.xml = xml;
            this.p = p;
            this.task = task;
            space = p.getAddressFactory().getDefaultAddressSpace();
        }

        boolean mapped(Address a) {
            return a != null && !a.getAddressSpace().isOverlaySpace() && space.equals(a.getAddressSpace());
        }
        String pc(Address a) { return Long.toUnsignedString(a.getOffset(),16); }
        void attr(String key, Object value) throws Exception {
            if (value == null) return;
            String s = value.toString();
            if (s.length()>65536 || s.chars().anyMatch(c -> c < 32))
                throw new IOException("Oversize or control character in " + key);
            xml.writeAttribute(key, s);
        }
        void start(String tag, Object... attrs) throws Exception {
            task.checkCancelled();
            if (++count > 100000) throw new IOException("Too many migration records");
            xml.writeStartElement(tag);
            for (int i=0; i<attrs.length; i+=2) attr((String)attrs[i],attrs[i+1]);
        }
        void end() throws Exception { xml.writeEndElement(); }
        void skip(String why) throws Exception { start("SKIPPED","REASON",why); end(); }

        void type(DataType t) throws Exception {
            attr("DATATYPE",t.getDisplayName());
            while (t instanceof Array || t instanceof Pointer) {
                if (t instanceof Pointer ptr && ptr.getLength()!=p.getDefaultPointerSize())
                    attr("UNSUPPORTED","non-native pointer");
                t = t instanceof Array a ? a.getDataType() : ((Pointer)t).getDataType();
                if (t == null) break;
            }
            if (t != null) attr("DATATYPE_NAMESPACE",t.getCategoryPath().getPath());
        }

        void types() throws Exception {
            start("DATATYPES");
            Iterator<DataType> it = p.getDataTypeManager().getAllDataTypes();
            while (it.hasNext()) {
                task.checkCancelled();
                DataType t = it.next();
                if (t instanceof Array || t instanceof Pointer || t instanceof BuiltIn) continue;
                String kind = t instanceof Structure ? "STRUCTURE" : t instanceof Union ? "UNION" :
                    t instanceof TypeDef ? "TYPE_DEF" : t instanceof FunctionDefinition ? "FUNCTION_DEF" :
                    t instanceof ghidra.program.model.data.Enum ? "ENUM" : null;
                if (kind == null) { skip("Unsupported type: "+t.getName()); continue; }
                start(kind,"NAME",t.getName(),"NAMESPACE",t.getCategoryPath().getPath());
                if (t.getLength()>0) { attr("SIZE",t.getLength()); attr("ALIGN",t.getAlignment()); }
                if (t instanceof TypeDef td) type(td.getDataType());
                if (t instanceof Composite c) {
                    for (DataTypeComponent f : c.getDefinedComponents()) {
                        start("MEMBER","NAME",f.getFieldName(),"OFFSET",f.getOffset(),"SIZE",f.getLength());
                        type(f.getDataType());
                        end();
                    }
                }
                if (t instanceof ghidra.program.model.data.Enum e) {
                    attr("SIGNED",e.isSigned());
                    for (String name : e.getNames()) {
                        start("ENUM_ENTRY","NAME",name,"VALUE",e.getValue(name)); end();
                    }
                }
                if (t instanceof FunctionDefinition f) {
                    attr("CONVENTION",f.getCallingConventionName());
                    attr("VARARGS",f.hasVarArgs());
                    start("RETURN_TYPE"); type(f.getReturnType()); end();
                    int i=0;
                    for (ParameterDefinition a : f.getArguments()) {
                        start("PARAMETER","NAME",a.getName(),"ORDINAL",i++); type(a.getDataType()); end();
                    }
                }
                end();
            }
            end();
        }
        void variable(String tag, Variable v) throws Exception {
            start(tag,"NAME",v.getName(),"SIZE",v.getLength(),"FIRST",v.getFirstUseOffset());
            type(v.getDataType());
            VariableStorage s = v.getVariableStorage();
            if (s.getVarnodeCount()==1 && !s.isForcedIndirect() && !s.isAutoStorage()) {
                Address a = s.getFirstVarnode().getAddress();
                attr("STORAGE",s.isStackStorage()?"stack":s.isRegisterStorage()?"register":"other");
                attr("OFFSET",Long.toUnsignedString(a.getOffset(),16));
                if (s.getRegister()!=null) attr("REGISTER",s.getRegister().getName());
            }
            end();
        }
        void write(String digest) throws Exception {
            start("PROGRAM","NAME",p.getName(),"IMAGE_BASE",pc(p.getImageBase()),
                "SHA256",digest,"BRIDGE","1","COMPILER",p.getCompilerSpec().getCompilerSpecID().getIdAsString());
            start("PROCESSOR","LANGUAGE_PROVIDER",p.getLanguageID().getIdAsString(),
                "ENDIAN",p.getLanguage().isBigEndian()?"big":"little"); end();
            start("MEMORY_MAP");
            for (MemoryBlock b : p.getMemory().getBlocks()) {
                if (!mapped(b.getStart()) || b.isMapped()) { skip("Overlay or alias region"); continue; }
                for (MemoryBlockSourceInfo src : b.getSourceInfos()) {
                    start("MEMORY_SECTION","NAME",b.getName(),"START_ADDR",pc(src.getMinAddress()),
                        "LENGTH",src.getLength(),"PERMISSIONS",(b.isRead()?"r":"")+
                        (b.isWrite()?"w":"")+(b.isExecute()?"x":""));
                    if (src.getFileBytes().isPresent())
                        attr("ORIGINAL_OFFSET", Math.addExact(src.getFileBytesOffset(),src.getFileBytes().get().getFileOffset()));
                    end();
                }
            }
            end();
            types();
            start("FUNCTIONS");
            for (Function f : p.getFunctionManager().getFunctions(true)) {
                if (!mapped(f.getEntryPoint())) { skip("Non-default function"); continue; }
                String entry = pc(f.getEntryPoint());
                start("FUNCTION","ENTRY_POINT",entry,"NAME",f.getName());
                if (f.getSignatureSource()==SourceType.USER_DEFINED) {
                    start("PROTOTYPE","CONVENTION",f.getCallingConventionName(),
                        "VARARGS",f.hasVarArgs(),"CUSTOM",f.hasCustomVariableStorage());
                    start("RETURN_TYPE"); type(f.getReturnType()); end();
                    for (Parameter a : f.getParameters()) variable("PARAMETER",a);
                    end();
                }
                for (Variable v : f.getLocalVariables())
                    if (v.getSource()==SourceType.USER_DEFINED) variable("LOCAL",v);
                Set<String> tags = new TreeSet<>();
                for (FunctionTag tag : f.getTags()) {
                    if (tag.getName().contains(",")) { skip("Comma in function tag"); tags.clear(); break; }
                    tags.add(tag.getName());
                }
                if (!tags.isEmpty()) { start("TAGS","ADDRESS",entry,"VALUE",String.join(",",tags)); end(); }
                end();
            }
            end();
            start("SYMBOL_TABLE");
            SymbolIterator symbols = p.getSymbolTable().getAllSymbols(false);
            while (symbols.hasNext()) {
                task.checkCancelled();
                Symbol s=symbols.next();
                if (s.isPrimary() && mapped(s.getAddress()) && s.getSource()==SourceType.USER_DEFINED &&
                        (s.getSymbolType()==SymbolType.FUNCTION || s.getSymbolType()==SymbolType.LABEL)) {
                    start("SYMBOL","PRIMARY","y","SOURCE_TYPE","USER_DEFINED","ADDRESS",pc(s.getAddress()),"NAME",s.getName());
                    end();
                }
            }
            end();
            start("BOOKMARKS");
            Iterator<Bookmark> books = p.getBookmarkManager().getBookmarksIterator();
            while (books.hasNext()) {
                Bookmark b=books.next();
                if (!mapped(b.getAddress())) { skip("Non-default bookmark"); continue; }
                start("BOOKMARK","ADDRESS",pc(b.getAddress()),"CATEGORY",b.getCategory(),
                    "TYPE",b.getTypeString(),"DESCRIPTION",b.getComment()); end();
            }
            end();
            start("COMMENTS");
            Listing listing = p.getListing();
            for (Address a : listing.getCommentAddressIterator(p.getMemory(),true)) {
                if (!mapped(a)) { skip("Non-default comment"); continue; }
                for (CommentType t : CommentType.values()) {
                    String value=listing.getComment(t,a);
                    if (value==null) continue;
                    if (t==CommentType.REPEATABLE) { skip("Repeatable comment"); continue; }
                    start("COMMENT","TYPE",t==CommentType.EOL?"end-of-line":t.name().toLowerCase(Locale.ROOT),
                        "ADDRESS",pc(a));
                    xml.writeCharacters(value);
                    end();
                }
            }
            end();
            start("MARKUP");
            for (Address a : p.getReferenceManager().getReferenceSourceIterator(p.getMemory(),true)) {
                task.checkCancelled();
                for (Reference r : p.getReferenceManager().getReferencesFrom(a)) {
                    if (r.getSource()!=SourceType.USER_DEFINED) continue;
                    if (!mapped(a)||!mapped(r.getToAddress())||r.isOffsetReference()||r.isShiftedReference()) {
                        skip("Unsupported reference space or expression"); continue;
                    }
                    start("MEMORY_REFERENCE","ADDRESS",pc(a),"TO_ADDRESS",pc(r.getToAddress()),
                        "TYPE",r.getReferenceType().getName(),"OPERAND_INDEX",r.getOperandIndex(),
                        "USER_DEFINED","y","PRIMARY",r.isPrimary()); end();
                }
            }
            end();
            IntRangeMap colors=p.getIntRangeMap(PropertyBasedBackgroundColorModel.COLOR_PROPERTY_NAME);
            if (colors!=null) for (Address a : colors.getAddressSet().getAddresses(true)) {
                if (mapped(a)) { start("COLOR","ADDRESS",pc(a),"VALUE",String.format("#%06x",colors.getValue(a)&0xffffff)); end(); }
            }
            end();
            xml.flush();
        }
    }
}
