// An ASP.NET Core (Kestrel) server configured the documented way for PEM
// files: an endpoint with Certificate:Path and Certificate:KeyPath.
// Usage: dotnet run kestrel.cs -- <chain file> <key file>. Prints the port,
// then serves on 127.0.0.1 until its standard input ends, and then shuts
// down and disposes the host, so that on Windows the key container .NET
// made for the leaf key in the user profile can be deleted; a killed
// process leaves it behind. Needs the .NET 10 SDK or newer.

#:sdk Microsoft.NET.Sdk.Web

using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
// The slim builder leaves out loading HTTPS settings from configuration.
builder.WebHost.UseKestrelHttpsConfiguration();
builder.Configuration["Kestrel:Endpoints:Https:Url"] = "https://127.0.0.1:0";
builder.Configuration["Kestrel:Endpoints:Https:Certificate:Path"] = args[0];
builder.Configuration["Kestrel:Endpoints:Https:Certificate:KeyPath"] = args[1];
var app = builder.Build();
app.MapGet("/", () => "ok\n");
await app.StartAsync();
var address = app.Services.GetRequiredService<IServer>().Features.GetRequiredFeature<IServerAddressesFeature>().Addresses.First();
Console.WriteLine(new Uri(address).Port);
await Console.In.ReadToEndAsync();
await app.StopAsync();
await app.DisposeAsync();
