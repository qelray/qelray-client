namespace Ma.Vpn.Desktop;

// Only the local, ephemeral SOCKS access token is exposed to the adapter.
// No endpoint, managed credential, or server configuration is included.
internal sealed record LocalSocksAccess(int Port,string Password)
{
    public override string ToString()=>"LocalSocksAccess (private)";
}
