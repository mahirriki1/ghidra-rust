// Original JVM field and instance-argument fixture for static inspection.
public final class Fields {
    public int offset;
    public static int last;

    public int adjust(int value) {
        last = value + offset;
        return last;
    }

    public int sample(int value) {
        try {
            return adjust(value);
        } finally {
            last = 0;
        }
    }
}
