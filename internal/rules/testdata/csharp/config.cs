public class Startup
{
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment())
        {
            // ok: wdr-cs-developer-exception-page
            app.UseDeveloperExceptionPage();
        }
        // ruleid: wdr-cs-developer-exception-page
        app.UseDeveloperExceptionPage();
        // ruleid: wdr-cs-cors-any-origin-credentials
        app.UseCors(b => b.SetIsOriginAllowed(o => true).AllowAnyHeader().AllowCredentials());
        // ok: wdr-cs-cors-any-origin-credentials
        app.UseCors(b => b.WithOrigins("https://app.example.com").AllowCredentials());
    }

    public void Serialization(Stream stream, string json)
    {
        // ruleid: wdr-cs-unsafe-deserialization
        var f = new BinaryFormatter();
        // ruleid: wdr-cs-unsafe-deserialization
        var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        // ok: wdr-cs-unsafe-deserialization
        var n = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        // ok: wdr-cs-unsafe-deserialization
        var o = JsonSerializer.Deserialize<Order>(json);
        // ruleid: wdr-cs-xxe
        var x = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        // ok: wdr-cs-xxe
        var y = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
    }

    public void Crypto(byte[] data)
    {
        // ruleid: wdr-cs-weak-hash
        var md5 = MD5.Create();
        // ok: wdr-cs-weak-hash
        var sha = SHA256.HashData(data);
        // ruleid: wdr-cs-weak-cipher
        var des = DES.Create();
        var aes = Aes.Create();
        // ruleid: wdr-cs-weak-cipher
        aes.Mode = CipherMode.ECB;
        // ok: wdr-cs-weak-cipher
        aes.Mode = CipherMode.CBC;
        var random = new Random();
        // ruleid: wdr-cs-insecure-random-secret
        var resetToken = random.Next().ToString();
        // ok: wdr-cs-insecure-random-secret
        var delay = random.Next(100);
        // ok: wdr-cs-insecure-random-secret
        var apiToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }

    public void Http(HttpResponse response)
    {
        var handler = new HttpClientHandler();
        // ruleid: wdr-cs-tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
        // ok: wdr-cs-tls-verification-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        // ruleid: wdr-cs-jwt-validation-disabled
        var p = new TokenValidationParameters { ValidateIssuerSigningKey = false };
        // ok: wdr-cs-jwt-validation-disabled
        var q = new TokenValidationParameters { ValidateIssuerSigningKey = true };
        // ruleid: wdr-cs-insecure-cookie
        response.Cookies.Append("sid", id, new CookieOptions { HttpOnly = false, Secure = true });
        // ok: wdr-cs-insecure-cookie
        response.Cookies.Append("sid", id, new CookieOptions { HttpOnly = true, Secure = true });
    }
}
