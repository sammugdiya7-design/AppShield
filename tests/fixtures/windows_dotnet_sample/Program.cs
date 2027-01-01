using System;
using System.IO;
using System.Text.Json;
using WindowsSampleLib;

namespace WindowsSampleApp;

public sealed record AppConfig(string config_version, int factor_a, int factor_b);

public static class Program
{
    public static int Main(string[] args)
    {
        string baseDir = AppContext.BaseDirectory;
        string cfgPath = Path.Combine(baseDir, "appsettings.json");
        if (!File.Exists(cfgPath))
        {
            Console.Error.WriteLine($"Missing appsettings.json at {cfgPath}");
            return 2;
        }
        var cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(cfgPath));
        if (cfg is null)
        {
            Console.Error.WriteLine("Failed to parse appsettings.json");
            return 3;
        }

        int checksum = MathHelper.ComputeCheck(cfg.factor_a, cfg.factor_b);
        string stateFile = args.Length >= 2 && args[0] == "--state-file"
            ? args[1]
            : Path.Combine(Path.GetTempPath(), "appshield_win_sample_state.txt");

        string restartStatus = "FIRST_RUN";
        if (File.Exists(stateFile))
        {
            string prev = File.ReadAllText(stateFile).Trim();
            restartStatus = prev == $"checksum={checksum}" ? "RESTART_OK" : "RESTART_MISMATCH";
        }
        else
        {
            File.WriteAllText(stateFile, $"checksum={checksum}");
        }

        Console.WriteLine($"APPSHIELD_WIN_SAMPLE_OK checksum={checksum} config={cfg.config_version} state={restartStatus}");
        return checksum == 42 ? 0 : 1;
    }
}
