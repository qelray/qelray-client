using System.Runtime.InteropServices;

namespace Ma.Vpn.Desktop;

internal static class EnginePins
{
    internal static string? Current => For(RuntimeInformation.RuntimeIdentifier);

    internal static string? For(string rid) => rid switch
    {
        "linux-x64" => "27477546dfe625164ce3638820bae775689e27e6a8abcf3bbe7b9a07141bc4d7",
        "linux-arm64" => "ba68bf2d4fa1d51202d44e1a42b9fa4412cee440d43247f31a87a3e526395e2e",
        "win-x64" => "83db20171dd1bcaaf20fb62fd4047696455c7087c57ff45002063d1831f39f78",
        "win-arm64" => "c5eb950fb9c697f7b07a1e82673c48ce4b100d5055ec5de4e596242e7923ffbc",
        "win-x86" => "bc4b0db48572f0b46e5552a5fe65e81ceffb2c9632028ac11b423e39c943c53b",
        "osx-x64" => "17cce82ebcb07465ee04d922524f6e6c29c5ef6f0616bd958f40a95330505146",
        "osx-arm64" => "555b9b3e6bbc282d3ec99987f3dc97e97d9ec4a8cf9fe63aaed26ded2b65d484",
        _ => null
    };
}
