using Ma.Vpn.Desktop;
using Xunit;

public sealed class NoticePagesTests
{
    [Fact]
    public void PreservesEveryCharacterAndSurrogatePair()
    {
        string text = new string('x', NoticePages.PageSize - 1) + "🌐" + new string('y', 3000) + "\r\n" + new string('z', 4500);
        IReadOnlyList<string> pages = NoticePages.Split(text);
        Assert.Equal(text, string.Concat(pages));
        Assert.All(pages, page => Assert.InRange(page.Length, 1, NoticePages.PageSize));
        Assert.False(char.IsHighSurrogate(pages[0][^1]));
        Assert.EndsWith("\r\n", pages[1]);
    }

    [Fact]
    public void RejectsEmptyNotices() => Assert.Throws<InvalidDataException>(() => NoticePages.Split(" \n"));
}
