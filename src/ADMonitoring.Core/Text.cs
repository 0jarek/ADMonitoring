namespace ADMonitoring.Core;

public static class TextExtensions
{
    /// <summary>Najwyżej n znaków; nie rozcina znaku zapisanego parą (np. emoji), bo połówki baza nie przyjmie.</summary>
    public static string Clip(this string s, int n) => s.Length <= n ? s : s[..(n > 0 && char.IsHighSurrogate(s[n - 1]) ? n - 1 : n)];
}
