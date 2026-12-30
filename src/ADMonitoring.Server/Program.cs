using System.Net;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.AspNetCore.Server.Kestrel.Https;

// Jeden program, trzy usługi Windows na trzech kontach: ingest (odbiór), panel (WWW), maintenance (utrzymanie).
// komunikaty i eksport takie same niezależnie od ustawień regionalnych serwera
System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;
var role = args.FirstOrDefault() ?? "";
switch (role)
{
    case "ingest": await RunIngest(); break;
    case "panel": await RunPanel(); break;
    case "maintenance": await RunMaintenance(); break;
    case "schema": return await RunSchema();
    case "purge": return await RunPurge();
    default: Console.Error.WriteLine("Użycie: ADMonitoring.Server ingest|panel|maintenance|schema|purge"); return 2;
}
return 0;

void AddService(IServiceCollection s, string name)
{
    s.AddWindowsService(x => x.ServiceName = name);
    s.Configure<Microsoft.Extensions.Logging.EventLog.EventLogSettings>(x => x.SourceName = name);     // każda usługa ma własne źródło w dzienniku Application
}

WebApplicationBuilder Web(string service)
{
    var b = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args[1..], ContentRootPath = AppContext.BaseDirectory });
    AddService(b.Services, service);
    b.Services.ConfigureHttpJsonOptions(o => { o.SerializerOptions.Encoder = Json.Options.Encoder; });
    b.WebHost.ConfigureKestrel(k => k.AddServerHeader = false);
    return b;
}

async Task RunIngest()
{
    var b = Web("ADMonitoringIngest"); var o = b.Configuration.GetSection("Ingest").Get<IngestOptions>() ?? new();
    if (o.CaThumbprint.Length == 0 || o.AllowedAgents.Length == 0) throw new InvalidOperationException("Ustaw Ingest:CaThumbprint i Ingest:AllowedAgents.");
    b.Services.AddSingleton(StorageSetup.Ingest(b.Configuration));
    if (StorageSetup.FileIngest(b.Configuration) is { } files) b.Services.AddSingleton(files);
    b.Services.AddSingleton<Enricher>().AddHostedService(s => s.GetRequiredService<Enricher>());
    b.Services.AddRequestDecompression();
    b.Services.AddGate((s, ct) => s.GetRequiredService<IIngestStore>().IsReadyAsync(ct));
    b.WebHost.ConfigureKestrel(k =>
    {
        k.Limits.MaxRequestBodySize = o.MaxRequestMB * 1024L * 1024;
        k.ListenAnyIP(o.Port, l => l.UseHttps(h =>
        {
            var name = string.IsNullOrEmpty(o.CertificateName) ? Certificates.MachineName() : o.CertificateName;
            h.ServerCertificateSelector = (_, _) => Certificates.Machine(name);
            h.CheckCertificateRevocation = o.CheckCertificateRevocation;
            h.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            h.ClientCertificateValidation = (cert, chain, errors) => Certificates.IsAllowed(cert, chain, errors, o);
        }));
    });
    var app = b.Build(); app.UseGate(); app.UseRequestDecompression(); app.MapIngest(o);
    await app.RunAsync();
}

async Task RunMaintenance()
{
    var b = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args[1..], ContentRootPath = AppContext.BaseDirectory });
    AddService(b.Services, "ADMonitoringMaintenance");
    var store = StorageSetup.Maintenance(b.Configuration);
    b.Services.AddSingleton(store); b.Services.AddSingleton<MaintenanceRunner>();
    b.Services.AddHostedService<MaintenanceWorker>();
    if (StorageSetup.FileMaintenance(b.Configuration) is { } files) b.Services.AddSingleton(files).AddHostedService<FileMaintenanceWorker>();
    await b.Build().RunAsync();
}

// schemat: uruchamia instalator, na koncie właściciela baz, którego nie używa żadna inna usługa
async Task<int> RunSchema()
{
    var b = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args[1..], ContentRootPath = AppContext.BaseDirectory });
    AddService(b.Services, "ADMonitoringSchema"); b.Services.AddSingleton(b.Configuration.GetSection("Maintenance").Get<MaintenanceOptions>() ?? new()); b.Services.AddHostedService<SchemaWorker>();
    b.Logging.AddFilter<Microsoft.Extensions.Logging.EventLog.EventLogLoggerProvider>("ADMonitoring", LogLevel.Information);      // instalator czeka na wpis 1001
    await b.Build().RunAsync(); return Environment.ExitCode;
}

// usuwanie danych: tylko stąd, ręcznie, na koncie osoby z grupy czyszczenia
async Task<int> RunPurge()
{
    if (OperatingSystem.IsWindows()) Console.OutputEncoding = System.Text.Encoding.UTF8;
    var verb = args.ElementAtOrDefault(1); if (verb is not ("list" or "delete" or "policy")) { Console.Error.WriteLine(PurgeCommand.Usage); return 2; }
    try
    {
        var x = PurgeCommand.Options(args[2..]);
        var conf = new ConfigurationBuilder().SetBasePath(AppContext.BaseDirectory).AddJsonFile("appsettings.json").AddJsonFile("appsettings.Production.json", true).AddEnvironmentVariables().Build();
        // PostgreSQL zna osoby z ostatniego uruchomienia konta-bazy.ps1, a grupa mogła się od tego czasu zmienić
        if (OperatingSystem.IsWindows() && StorageSetup.IsPostgres(conf))
        {
            var a = conf.GetSection("Access").Get<AccessOptions>() ?? new(); var group = a.PurgeGroup.Contains('\\') ? a.PurgeGroup : $"{(a.NetBios.Length > 0 ? a.NetBios : a.Domain)}\\{a.PurgeGroup}"; using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            if (!new System.Security.Principal.WindowsPrincipal(id).IsInRole(group)) throw new InvalidOperationException($"konto {id.Name} nie należy do grupy {group} (po dodaniu do grupy zaloguj się ponownie)");
        }
        var store = StorageSetup.Purge(conf, x.ContainsKey("--files"));
        void WindowsLog(string m) { if (OperatingSystem.IsWindows()) System.Diagnostics.EventLog.WriteEntry("ADMonitoringMaintenance", m, System.Diagnostics.EventLogEntryType.Warning, 1000); }
        return await new PurgeCommand(store, Console.Out, q => { Console.Write(q); return Console.ReadLine(); }, WindowsLog).RunAsync(verb, x, DateTime.UtcNow, default);
    }
    catch (Exception ex) when (ex is InvalidOperationException or System.Data.Common.DbException) { Console.Error.WriteLine($"BŁĄD: {ex.GetBaseException().Message}"); return 1; }
}

async Task RunPanel()
{
    var b = Web("ADMonitoringPanel"); var o = b.Configuration.GetSection("Panel").Get<PanelOptions>() ?? new(); var access = b.Configuration.GetSection("Access").Get<AccessOptions>() ?? new();
    if (access.Domain.Length == 0) throw new InvalidOperationException("Ustaw Access:Domain.");
    WellKnownSids.AddOwnGroups(access);
    b.Services.AddSingleton(access); b.Services.AddSingleton(StorageSetup.Panel(b.Configuration)); b.Services.AddSingleton(new AdLookup(access));
    b.Services.AddSingleton<MonitoredDomains>(); b.Services.AddSingleton<AccessService>(); b.Services.AddHttpContextAccessor(); b.Services.AddSingleton<NameResolver>(); b.Services.AddHostedService<AlertEngine>();
    var files = new FileFeature(StorageSetup.FilePanel(b.Configuration)); b.Services.AddSingleton(files); if (files.Store is not null) b.Services.AddHostedService<FileAlertEngine>();
    b.Services.AddSingleton(new NotifySender((string.IsNullOrEmpty(o.PublicUrl) ? $"https://{(string.IsNullOrEmpty(o.CertificateName) ? Certificates.MachineName() : o.CertificateName)}{(o.Port == 443 ? "" : ":" + o.Port)}" : o.PublicUrl).TrimEnd('/')));
    b.Services.AddSingleton<NotifyChannels>().AddSingleton<NotifyWorker>().AddHostedService(s => s.GetRequiredService<NotifyWorker>());
    b.Services.AddSingleton<ReportBuilder>().AddHostedService<ReportWorker>();
    b.Services.AddGate((s, ct) => s.GetRequiredService<IPanelStore>().IsReadyAsync(ct), s => Seed.DefaultsAsync(s.GetRequiredService<IPanelStore>(), s.GetRequiredService<AdLookup>(), access, s.GetRequiredService<ILogger<StorageGate>>()));
    b.Services.AddPanelAuth(o); b.Services.AddResponseCompression(x => x.EnableForHttps = false);
    b.WebHost.ConfigureKestrel(k =>
    {
        k.Limits.MaxRequestBodySize = 1024 * 1024; k.Limits.MaxRequestHeadersTotalSize = 64 * 1024;     // bilety Kerberos bywają duże
        k.ListenAnyIP(o.Port, l => l.UseHttps(h => { var name = string.IsNullOrEmpty(o.CertificateName) ? Certificates.MachineName() : o.CertificateName; h.ServerCertificateSelector = (_, _) => Certificates.Machine(name); }));
    });
    var app = b.Build();
    app.UsePanelSecurity(); app.UseGate(); app.UseDefaultFiles(); app.UseStaticFiles(new StaticFileOptions { OnPrepareResponse = c => c.Context.Response.Headers.CacheControl = c.Context.Request.Path.StartsWithSegments("/assets") ? "public, max-age=31536000, immutable" : "no-cache" });
    app.UseAuthentication(); app.UseAuthorization();
    app.MapAuth(); app.MapPanelApi(); app.MapFallback("/api/{**rest}", () => Results.NotFound()); app.MapFallbackToFile("index.html");
    await app.RunAsync();
}
