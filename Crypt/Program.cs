var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

var summaries = new[]
{
    "Freezing", "Bracing", "Chilly", "Cool", "Mild", "Warm", "Balmy", "Hot", "Sweltering", "Scorching"
};

app.MapGet("/weatherforecast", (string data) =>
{
    //GenRsa.xyz();
    try
    {
        GenRsa.Start(data);
    } catch (Exception ex) {
        Console.WriteLine("Exception: " + ex.Message + "\n"+ ex.StackTrace);
    }

    var forecast =  Enumerable.Range(1, 5).Select(index =>
        new WeatherForecast
        (
            DateOnly.FromDateTime(DateTime.Now.AddDays(index)),
            Random.Shared.Next(-20, 55),
            summaries[Random.Shared.Next(summaries.Length)]
        ))
        .ToArray();
    return forecast;
})
.WithName("GetWeatherForecast");


app.MapPost("/decrypt", (Request request) =>
{
    string q = "";
    try
    {
        if (Base64Validator.IsValidBase64(request.Data))
            q = GenRsa.Start(request.Data);
    }
    catch (Exception ex)
    {
        Console.WriteLine("Exception: " + ex.Message + "\n" + ex.StackTrace);
    }
    return Results.Ok($"Received request: {q}");
});

app.MapPost("/aes-decrypt", (Request request) =>
{
    string q = "";
    try
    {
        // if (Base64Validator.IsValidBase64(request.Data))

        // GenRsa.AesCB();
            string SessionKey = GenRsa.Start(request.SessionKey);

            q = GenRsa.AesStart(
                request.Data
                , SessionKey
                , request.Nonce
            ); 
    }
    catch (Exception ex)
    {
        Console.WriteLine("Exception: " + ex.Message + "\n" + ex.StackTrace);
    }
    return Results.Ok($"Received request: {q}");
});

app.Run();

record WeatherForecast(DateOnly Date, int TemperatureC, string? Summary)
{
    public int TemperatureF => 32 + (int)(TemperatureC / 0.5556);
}

public class Request
{
    public string Data { get; set; } = "";
    public string SessionKey { get; set; } = "";
    public string Nonce { get; set; } = "";
}