// Original bytecode fixture. Compile and inspect only.
namespace Sensors
{
    public static class Readings
    {
        public static int Scale(int value)
        {
            return value * 3 + 7;
        }

        public static int Total(int value, bool enabled)
        {
            return enabled ? Scale(value) : 0;
        }

        public static int Classify(int channel)
        {
            switch (channel)
            {
                case 2: return 12;
                case 3: return 21;
                case 4: return 29;
                case 5: return 48;
                default: return -1;
            }
        }

        public static int Ratio(int divisor)
        {
            try
            {
                return 100 / divisor;
            }
            catch (System.DivideByZeroException)
            {
                return -1;
            }
        }
    }
}
