namespace ADMonitoring.Tests;

public sealed class DeployScriptTests
{
    /// <summary>PowerShell 5.1 czyta plik bez BOM jako ANSI, a część bajtów polskich liter to dla niego cudzysłowy.</summary>
    [Fact]
    public void Scripts_for_windows_have_a_byte_order_mark()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory); while (d is not null && !Directory.Exists(Path.Combine(d.FullName, "deploy"))) d = d.Parent;
        var files = Directory.GetFiles(Path.Combine(d!.FullName, "deploy"), "*.ps1"); Assert.NotEmpty(files);
        Assert.All(files, f => { var b = File.ReadAllBytes(f); Assert.True(b.AsSpan().StartsWith("\uFEFF"u8) || b.All(x => x < 128), Path.GetFileName(f)); });
    }
}
