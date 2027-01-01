// Original CIL field and instance-argument fixture for static inspection.
namespace Sensors
{
    public sealed class Fields
    {
        public int Offset;
        public static int Last;

        public int Adjust(int value)
        {
            Last = value + Offset;
            return Last;
        }

        public int Sample(int value)
        {
            try
            {
                return Adjust(value);
            }
            finally
            {
                Last = 0;
            }
        }
    }
}
