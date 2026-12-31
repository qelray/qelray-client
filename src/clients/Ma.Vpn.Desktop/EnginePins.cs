using System.Runtime.InteropServices;

namespace Ma.Vpn.Desktop;

internal static class EnginePins
{
    internal static string? Current => For(RuntimeInformation.RuntimeIdentifier);

    internal static string? For(string rid) => rid switch
    {
        "linux-x64" => "27477546dfe625164ce3638820bae775689e27e6a8abcf3bbe7b9a07141bc4d7",
        "linux-arm64" => "ba68bf2d4fa1d51202d44e1a42b9fa4412cee440d43247f31a87a3e526395e2e",
        "win-x64" => "7fc71d32df0052caec7b26c8fe7e218e54ba27c5c79b86274c52eb925d894bfe",
        "win-arm64" => "1871476d0050bde49fbaddcf312547565c10411f4bb70a06dac5ea498b189215",
        "win-x86" => "3e1ff5673a4a35f45fab42d624feba8150b3d2ea30697027d267d3a87cedf3f4",
        "osx-x64" => "1196cd9b9d8d01115cb0c6a19f081b777568d60e5a3e027bb16f74b319496f93",
        "osx-arm64" => "ed887843613a7fe68427312a267fb9b9e9ea866f2b0f7fc038808727b4f56559",
        _ => null
    };
}
