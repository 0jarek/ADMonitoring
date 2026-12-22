using System.Net.Security;
using ADMonitoring.Agent;
using Microsoft.Extensions.Options;

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Agent działa tylko na Windows (WEC).");

var b = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args, ContentRootPath = AppContext.BaseDirectory });
b.Services.AddWindowsService(x => x.ServiceName = "ADMonitoringAgent");
b.Services.Configure<Microsoft.Extensions.Logging.EventLog.EventLogSettings>(x => x.SourceName = "ADMonitoringAgent");
b.Services.Configure<AgentOptions>(b.Configuration.GetSection("Agent"));
b.Services.AddSingleton<IEventLogSource, WindowsEventLogSource>();
b.Services.AddSingleton(s => { var o = s.GetRequiredService<IOptions<AgentOptions>>().Value; return new Spool(o.DataDir, o.MaxQueueMB * 1024 * 1024); });
b.Services.AddSingleton<Collector>();
b.Services.AddSingleton(s =>
{
    var o = s.GetRequiredService<IOptions<AgentOptions>>().Value;
    var name = string.IsNullOrEmpty(o.CertificateName) ? Net.MachineName() : o.CertificateName;
    return new HttpClient(new SocketsHttpHandler
    {
        // certyfikat wybierany przy każdym połączeniu, więc odnowienie nie wymaga restartu usługi
        SslOptions = new SslClientAuthenticationOptions { LocalCertificateSelectionCallback = (_, _, _, _, _) => Net.MachineCertificate(name), CertificateRevocationCheckMode = o.CheckCertificateRevocation ? System.Security.Cryptography.X509Certificates.X509RevocationMode.Online : System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck },
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
    }) { Timeout = TimeSpan.FromMinutes(2) };
});
b.Services.AddHostedService<CollectWorker>();
b.Services.AddHostedService<SendWorker>();
b.Services.AddHostedService<DirectorySync>();
b.Build().Run();
