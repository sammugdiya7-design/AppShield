using System;

namespace WindowsSampleApp;

public static class Program
{
    public static int Main(string[] args)
    {
        int checksum = ComputeCheck(21, 2);
        Console.WriteLine($"APPSHIELD_WIN_SAMPLE_OK checksum={checksum}");
        return checksum == 42 ? 0 : 1;
    }

    public static int ComputeCheck(int a, int b) => a * b;
}
