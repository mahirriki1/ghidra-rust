// Original interchange fixture for the optional Ghidra Script Manager exporter.
// Runs the XML writer only. It does not start Ghidra or open a program.
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.util.List;
import java.util.TreeSet;

public class AnalystMarksFixture {
	public static void main(String[] args) throws Exception {
		Path file = Path.of(args[0]);
		String language = "x86:LE:64:default";
		long base = 0x140000000L;
		var export = new ExportAnalystMarks.Export("12".repeat(32), language, base);
		export.tags(base + 0x1000, new TreeSet<>(List.of("π & α", "Mark \"this\"")));
		for (String invalid : List.of("", "one,two", "x\u202ey", "\u00a0space", "π".repeat(41))) {
			try {
				export.tags(base, new TreeSet<>(List.of(invalid)));
				throw new AssertionError("Accepted an invalid tag");
			}
			catch (IOException expected) {
				// Invalid fields add nothing to the document.
			}
		}
		export.color(base + 0x1000, 0xff203080);
		export.save(file);

		var other = new ExportAnalystMarks.Export("34".repeat(32), language, base);
		other.color(base + 0x1000, 0xff203000);
		try {
			other.save(file);
			throw new AssertionError("Overwrote an existing file");
		}
		catch (FileAlreadyExistsException expected) {
			// The Rust reader also checks the original file contents.
		}
		var full = new ExportAnalystMarks.Export("34".repeat(32), language, base);
		for (int i = 0; i < 4096; i++) {
			full.color(base + i, 0xff203000);
		}
		try {
			full.color(base + 4096, 0xff203000);
			throw new AssertionError("Accepted a 4,097th field");
		}
		catch (IOException expected) {
			// A selection that exceeds the review budget cannot be written.
		}
	}
}
