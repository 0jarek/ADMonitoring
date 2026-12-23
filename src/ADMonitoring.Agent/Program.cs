using System.Net.Security;
using ADMonitoring.Agent;
using Microsoft.Extensions.Options;

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Agent działa tylko na Windows (WEC).");

// jeden program, dwie usługi: AD i systemy (bez argumentu) oraz pliki („files”). Osobne procesy, więc ruch z serwerów plików nie wstrzyma zdarzeń z AD.
var files = args.FirstOrDefault() == "files"; var service = files ? "ADMonitoringFiles" : "ADMonitoringAgent";
if (files) System.Diagnostics.Process.GetCurrentProcess().PriorityClass = System.Diagnostics.ProcessPriorityClass.BelowNormal;
var b = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = files ? args[1..] : args, ContentRootPath = AppContext.BaseDirectory });
b.Services.AddWindowsService(x => x.ServiceName = service);
b.Services.Configure<Microsoft.Extensions.Logging.EventLog.EventLogSettings>(x => x.SourceName = service);
if (files) b.Services.Configure<AgentOptions>(o => o.UseFiles());
b.Services.Configure<AgentOptions>(b.Configuration.GetSection("Agent"));
b.Services.AddSingleton<IEventLogSource, WindowsEventLogSource>();
b.Services.AddSingleton(s => { var o = s.GetRequiredService<IOptions<AgentOptions>>().Value; return new Spool(o.DataDir, o.MaxQueueMB * 1024 * 1024); });
if (files) b.Services.AddSingleton<Collector, ADMonitoring.Agent.Files.FileCollector>(); else b.Services.AddSingleton<Collector>();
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
if (!files) b.Services.AddHostedService<DirectorySync>();
b.Build().Run();
