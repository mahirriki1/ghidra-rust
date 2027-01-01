// Original bytecode fixture. Compile and inspect only.
public final class Readings {
    private Readings() {}

    static int scale(int value) {
        return value * 3 + 7;
    }

    static int total(int value, boolean enabled) {
        return enabled ? scale(value) : 0;
    }

    static int classify(int channel) {
        switch (channel) {
            case 2: return 12;
            case 7: return 21;
            case 80: return 29;
            default: return -1;
        }
    }

    static int ratio(int divisor) {
        try {
            return 100 / divisor;
        } catch (ArithmeticException ignored) {
            return -1;
        }
    }
}
