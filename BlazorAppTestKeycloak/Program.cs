using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace BlazorAppTestKeycloak
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            // Blazor
            builder.Services.AddRazorPages();
            builder.Services.AddServerSideBlazor();

            // --- OIDC ---------------------------------------------------------
            var cfg = builder.Configuration.GetSection("OpenIdConnect");

            builder.Services
                .AddAuthentication(options =>
                {
                    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme; // "Cookies"
                    options.DefaultChallengeScheme = "oidc";
                })
                .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme)
                .AddOpenIdConnect("oidc", options =>
                {
                    // Base
                    options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                    options.Authority = cfg["Authority"];                 // usa discovery
                    options.RequireHttpsMetadata = bool.Parse(cfg["RequireHttpsMetadata"] ?? "true");
                    options.ClientId = cfg["ClientId"];
                    options.ClientSecret = cfg["ClientSecret"];
                    options.SaveTokens = true;

                    // Code Flow
                    options.ResponseType = "code";
                    options.UsePkce = true;
                    options.ResponseMode = OpenIdConnectResponseMode.FormPost;

                    // Callback (devono esistere in Keycloak)
                    options.CallbackPath = cfg["CallbackPath"] ?? "/signin-oidc";
                    options.SignedOutCallbackPath = cfg["SignedOutCallbackPath"] ?? "/signout-callback-oidc";

                    // Scope minimi
                    options.Scope.Clear();
                    options.Scope.Add("openid");
                    options.Scope.Add("profile");
                    options.Scope.Add("email");

                    // Claim mapping tipici Keycloak
                    options.TokenValidationParameters = new TokenValidationParameters
                    {
                        NameClaimType = "preferred_username",
                        RoleClaimType = "roles",
                        ValidateAudience = false
                    };

                    // Fix SameSite in dev/proxy
                    options.NonceCookie.SameSite = SameSiteMode.Unspecified;
                    options.CorrelationCookie.SameSite = SameSiteMode.Unspecified;

                    // (Opzionale) log utili
                    options.Events = new OpenIdConnectEvents
                    {

                        OnRedirectToIdentityProvider = async ctx =>
                        {
                            // forza il download della configurazione e logga gli endpoint
                            var cfg = await options.ConfigurationManager!
                                           .GetConfigurationAsync(ctx.HttpContext.RequestAborted);
                            Console.WriteLine($"[OIDC] authorization_endpoint = {cfg.AuthorizationEndpoint}");
                            Console.WriteLine($"[OIDC] token_endpoint = {cfg.TokenEndpoint}");
                        },
                        OnRemoteFailure = ctx =>
                        {
                            Console.WriteLine("[OIDC] RemoteFailure: " + ctx.Failure?.Message);
                            ctx.HandleResponse();
                            ctx.Response.Redirect("/error");
                            return Task.CompletedTask;
                        },

                        //OnRedirectToIdentityProvider = ctx =>
                        //{
                        //    Console.WriteLine("[OIDC] AuthZ endpoint: " + options.Authority);
                        //    return Task.CompletedTask;
                        //},
                        //OnRemoteFailure = ctx =>
                        //{
                        //    Console.WriteLine("[OIDC] RemoteFailure: " + ctx.Failure?.Message);
                        //    ctx.HandleResponse();
                        //    ctx.Response.Redirect("/error");
                        //    return Task.CompletedTask;
                        //},
                        OnTokenResponseReceived = ctx =>
                        {
                            Console.WriteLine($"[OIDC] access_token? {!string.IsNullOrEmpty(ctx.TokenEndpointResponse?.AccessToken)}  id_token? {!string.IsNullOrEmpty(ctx.TokenEndpointResponse?.IdToken)}");
                            return Task.CompletedTask;
                        },

                    };
                });

            builder.Services.AddAuthorizationCore();
            // ------------------------------------------------------------------

            var app = builder.Build();

            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
                app.UseHsts();
            }

            app.UseHttpsRedirection();
            app.UseStaticFiles();
            app.UseRouting();

            // Auth pipeline
            app.UseAuthentication();
            app.UseAuthorization();

            // Endpoint “di servizio” per test
            app.MapGet("/login", async (HttpContext ctx, string? returnUrl) =>
            {
                var redirect = string.IsNullOrEmpty(returnUrl) ? "/" : returnUrl;
                await ctx.ChallengeAsync("oidc", new AuthenticationProperties { RedirectUri = redirect });
                return Results.Empty;
            });

            app.MapGet("/logout", async (HttpContext ctx) =>
            {
                await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                await ctx.SignOutAsync("oidc", new AuthenticationProperties { RedirectUri = "/" });
                return Results.Empty;
            });

            app.MapBlazorHub();
            app.MapFallbackToPage("/_Host");

            app.Run();
        }
    }
}
