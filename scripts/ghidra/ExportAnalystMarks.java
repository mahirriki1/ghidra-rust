// Export the selected function tags and listing background colors that
// Ghidra 12.2 omits from PROGRAM XML. Run in the Ghidra Script Manager,
// then use File > Import Ghidra XML in ghidra-rust to review the result.
// @category ghidra-rust

import ghidra.app.script.GhidraScript;
import ghidra.app.util.viewer.listingpanel.PropertyBasedBackgroundColorModel;
import ghidra.program.database.IntRangeMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamWriter;

public class ExportAnalystMarks extends GhidraScript {
	private static final int MAX_SELECTION = 65536;
	private static final int MAX_FIELDS = 4096;
	private static final int MAX_VALUES = 1024 * 1024;

	@Override
	protected void run() throws Exception {
		if (currentProgram == null || currentSelection == null || currentSelection.isEmpty() ||
			currentSelection.getNumAddresses() <= 0 ||
			currentSelection.getNumAddresses() > MAX_SELECTION) {
			throw new IOException("Select between 1 and 65,536 addresses in the listing.");
		}
		String hash = currentProgram.getExecutableSHA256();
		if (hash == null || !hash.matches("[0-9a-fA-F]{64}")) {
			throw new IOException("This program has no recorded executable SHA-256.");
		}
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		IntRangeMap colors = currentProgram.getIntRangeMap(
			PropertyBasedBackgroundColorModel.COLOR_PROPERTY_NAME);
		Export export = new Export(hash, currentProgram.getLanguageID().getIdAsString(),
			currentProgram.getImageBase().getOffset());
		AddressIterator addresses = currentSelection.getAddresses(true);
		int visited = 0;
		int skipped = 0;
		monitor.initialize(currentSelection.getNumAddresses());
		while (addresses.hasNext()) {
			monitor.checkCancelled();
			if (++visited > MAX_SELECTION) {
				throw new IOException("Selection exceeds 65,536 addresses.");
			}
			monitor.setProgress(visited);
			Address pc = addresses.next();
			if (!space.equals(pc.getAddressSpace()) || space.isOverlaySpace()) {
				skipped++;
				continue;
			}
			Integer color = colors == null ? null : colors.getValue(pc);
			if (color != null) {
				export.color(pc.getOffset(), color);
			}
			Function function = currentProgram.getFunctionManager().getFunctionAt(pc);
			if (function != null) {
				Set<FunctionTag> tags = function.getTags();
				if (!tags.isEmpty()) {
					if (tags.size() > 16) {
						throw new IOException("More than 16 tags at " + pc);
					}
					Set<String> names = new TreeSet<>();
					for (FunctionTag tag : tags) {
						names.add(tag.getName());
					}
					export.tags(pc.getOffset(), names);
				}
			}
		}
		if (export.fields == 0) {
			println("No tags or colors in this selection. Skipped " + skipped +
				" addresses outside the default space.");
			return;
		}
		Path path = askFile("Choose a new XML file for the selected marks", "Export").toPath();
		monitor.checkCancelled();
		export.save(path);
		println("Exported " + export.fields + " fields. Skipped " + skipped +
			" addresses outside the default space.");
	}

	// Finish and bound the document before creating a file. The destination
	// comes only from the user and CREATE_NEW never replaces an existing file.
	static final class Export {
		private final ByteArrayOutputStream data = new ByteArrayOutputStream();
		private final XMLStreamWriter xml;
		private int fields;
		private int values;

		Export(String hash, String language, long base) throws Exception {
			xml = XMLOutputFactory.newDefaultFactory().createXMLStreamWriter(data, "UTF-8");
			xml.writeStartDocument("UTF-8", "1.0");
			xml.writeStartElement("GHIDRA_RUST_MARKS");
			xml.writeAttribute("VERSION", "1");
			xml.writeAttribute("SHA256", hash);
			xml.writeAttribute("LANGUAGE_PROVIDER", language);
			xml.writeAttribute("IMAGE_BASE", Long.toHexString(base));
		}

		void color(long pc, int argb) throws Exception {
			field("COLOR", pc, String.format(Locale.ROOT, "#%06X", argb & 0xffffff));
		}

		// Match the desktop's single-line tag and XML character checks. Reject
		// the whole set if even one name would be silently changed or lost.
		private static boolean unsupported(int c) {
			return Character.isISOControl(c) || c == ',' || c == 0xad || c == 0x61c ||
				c == 0x180e || (0x200b <= c && c <= 0x200f) || (0x2028 <= c && c <= 0x202e) ||
				(0x2060 <= c && c <= 0x2064) || (0x2066 <= c && c <= 0x206f) ||
				(0xd800 <= c && c <= 0xdfff) || c == 0xfeff || (0xfff9 <= c && c <= 0xfffb) ||
				c == 0xfffe || c == 0xffff;
		}

		void tags(long pc, Set<String> names) throws Exception {
			if (names.isEmpty() || names.size() > 16) {
				throw new IOException("Expected 1–16 tags at " + Long.toHexString(pc));
			}
			for (String name : names) {
				if (name.isEmpty() || name.length() > 80 ||
					name.getBytes(StandardCharsets.UTF_8).length > 80 ||
					Character.isSpaceChar(name.codePointAt(0)) ||
					Character.isSpaceChar(name.codePointBefore(name.length())) ||
					name.codePoints().anyMatch(Export::unsupported)) {
					throw new IOException("Unsupported tag at " + Long.toHexString(pc) +
						". Use 1–80 UTF-8 bytes without commas, controls or outer spaces.");
				}
			}
			values += names.size() - 1; // Spaces added for display during review.
			field("TAGS", pc, String.join(",", names));
		}

		private void field(String kind, long pc, String value) throws Exception {
			values += value.getBytes(StandardCharsets.UTF_8).length;
			if (++fields > MAX_FIELDS || values > MAX_VALUES) {
				throw new IOException("More than 4,096 fields or 1 MiB. Select a smaller range.");
			}
			xml.writeEmptyElement(kind);
			xml.writeAttribute("ADDRESS", Long.toHexString(pc));
			xml.writeAttribute("VALUE", value);
		}

		void save(Path path) throws Exception {
			xml.writeEndElement();
			xml.writeEndDocument();
			xml.flush();
			xml.close();
			try (OutputStream file = Files.newOutputStream(path, StandardOpenOption.CREATE_NEW)) {
				data.writeTo(file);
			}
		}
	}
}
