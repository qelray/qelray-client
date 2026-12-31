namespace Ma.Vpn.Desktop;

internal static class NoticePages
{
    internal const int PageSize = 4096;

    internal static IReadOnlyList<string> Split(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new InvalidDataException("Empty notice file.");
        var pages = new List<string>();
        int start = 0;
        while (text.Length - start > PageSize)
        {
            int end = start + PageSize;
            int newline = text.LastIndexOf('\n', end - 1, PageSize / 2);
            if (newline >= start) end = newline + 1;
            else if (char.IsHighSurrogate(text[end - 1])) end--;
            pages.Add(text[start..end]);
            start = end;
        }
        pages.Add(text[start..]);
        return pages;
    }
}
