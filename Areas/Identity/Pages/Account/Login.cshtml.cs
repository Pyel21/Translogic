// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
#nullable disable

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Configuration;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using System.Text.Encodings.Web;

namespace TransportHub.Areas.Identity.Pages.Account
{
    public class LoginModel : PageModel
    {
        private readonly SignInManager<IdentityUser> _signInManager;
        private readonly ILogger<LoginModel> _logger;
        private readonly UserManager<IdentityUser> _userManager;
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly IConfiguration _configuration;
        private readonly IEmailSender _emailSender;
        private const string SpecialEmail = "lancegarry24@gmail.com"; // only this email uses confirmation

        // Dictionary to store failed login attempts
        private static readonly ConcurrentDictionary<string, (int Attempts, DateTime LastAttempt)> _failedLogins = new();
        private const int MaxAttempts = 5;
        private const int LockoutMinutes = 2;

        public LoginModel(
            SignInManager<IdentityUser> signInManager,
            ILogger<LoginModel> logger,
            UserManager<IdentityUser> userManager,
            IHttpClientFactory httpClientFactory,
            IConfiguration configuration,
            IEmailSender emailSender)
        {
            _signInManager = signInManager;
            _logger = logger;
            _userManager = userManager;
            _httpClientFactory = httpClientFactory;
            _configuration = configuration;
            _emailSender = emailSender;
        }

        [BindProperty]
        public InputModel Input { get; set; }

        public IList<AuthenticationScheme> ExternalLogins { get; set; }

        public string ReturnUrl { get; set; }

        [TempData]
        public string ErrorMessage { get; set; }

        // Expose Turnstile site key to the Razor page
        public string TurnstileSiteKey => _configuration["Turnstile:SiteKey"];        
        private string TurnstileSecretKey => _configuration["Turnstile:SecretKey"];

        public class InputModel
        {
            [Required]
            [EmailAddress]
            public string Email { get; set; }

            [Required]
            [DataType(DataType.Password)]
            public string Password { get; set; }

            [Display(Name = "Remember me?")]
            public bool RememberMe { get; set; }
        }

        public async Task OnGetAsync(string returnUrl = null)
        {
            if (!string.IsNullOrEmpty(ErrorMessage))
            {
                ModelState.AddModelError(string.Empty, ErrorMessage);
            }

            returnUrl ??= Url.Content("~/");

            // Clear the existing external cookie to ensure a clean login process
            await HttpContext.SignOutAsync(IdentityConstants.ExternalScheme);

            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();

            ReturnUrl = returnUrl;
        }

        public async Task<IActionResult> OnPostAsync(string returnUrl = null)
        {
            returnUrl ??= Url.Content("~/");

            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();

            if (ModelState.IsValid)
            {
                // 0) Verify Cloudflare Turnstile before any credential checks
                var captchaToken = Request.Form["cf-turnstile-response"].ToString();
                if (string.IsNullOrWhiteSpace(captchaToken))
                {
                    ModelState.AddModelError(string.Empty, "Captcha validation is required.");
                    return Page();
                }
                var captchaVerified = await VerifyTurnstileAsync(captchaToken);
                if (!captchaVerified)
                {
                    ModelState.AddModelError(string.Empty, "Captcha verification failed. Please try again.");
                    return Page();
                }

                // Check if user is in cooldown period
                var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                var key = $"{ipAddress}_{Input.Email}";

                if (_failedLogins.TryGetValue(key, out var loginInfo))
                {
                    if (loginInfo.Attempts >= MaxAttempts)
                    {
                        var timeSinceLastAttempt = DateTime.UtcNow - loginInfo.LastAttempt;
                        if (timeSinceLastAttempt < TimeSpan.FromMinutes(LockoutMinutes))
                        {
                            var remainingTime = TimeSpan.FromMinutes(LockoutMinutes) - timeSinceLastAttempt;
                            ModelState.AddModelError(string.Empty, $"Account is temporarily locked. Please try again in {remainingTime.Minutes} minutes and {remainingTime.Seconds} seconds.");
                            return Page();
                        }
                        else
                        {
                            // Reset attempts after cooldown period
                            _failedLogins.TryRemove(key, out _);
                        }
                    }
                }

                // ✅ Hardcoded Admin Credentials
                const string AdminEmail = "admin@gmail.com";
                const string AdminPassword = "lance123";

                // Check if the login credentials match the admin account
                if (Input.Email == AdminEmail && Input.Password == AdminPassword)
                {
                    // ✅ Store admin login in session
                    HttpContext.Session.SetString("AdminUser", Input.Email);
                    _logger.LogInformation("Admin logged in.");

                    // Reset failed attempts on successful login
                    _failedLogins.TryRemove(key, out _);

                    // ✅ Redirect to AdminDashboard
                    return RedirectToAction("AdminDashboard", "Home");
                }

                var existingUser = await _userManager.FindByEmailAsync(Input.Email);

                // Only enforce confirmation for special email
                if (existingUser != null && string.Equals(Input.Email, SpecialEmail, StringComparison.OrdinalIgnoreCase)
                    && !await _userManager.IsEmailConfirmedAsync(existingUser))
                {
                    try
                    {
                        var rawToken = await _userManager.GenerateEmailConfirmationTokenAsync(existingUser);
                        var encodedToken = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(rawToken));
                        var callbackUrl = Url.Page(
                            "/Account/ConfirmEmail",
                            pageHandler: null,
                            values: new { area = "Identity", userId = existingUser.Id, code = encodedToken, returnUrl = "/Identity/Account/Login" },
                            protocol: Request.Scheme);

                        var html = "<p>Please confirm your administrator email.</p>" +
                                   $"<p><a href=\"{HtmlEncoder.Default.Encode(callbackUrl)}\">Confirm Email</a></p>" +
                                   $"<p>If the button does not work, copy this URL:<br/>{HtmlEncoder.Default.Encode(callbackUrl)}</p>";

                        await _emailSender.SendEmailAsync(Input.Email, "Confirm your TransLogic account", html);
                        ModelState.AddModelError(string.Empty, "You must confirm your email. A new confirmation link has been sent.");
                        return Page();
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Failed to send confirmation email during login for {Email}", Input.Email);
                        ModelState.AddModelError(string.Empty, "Unable to send confirmation email. Please try again later.");
                        return Page();
                    }
                }

                // Regular user login
                var result = await _signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: false);

                if (result.Succeeded)
                {
                    _logger.LogInformation("User logged in.");
                    // Reset failed attempts on successful login
                    _failedLogins.TryRemove(key, out _);

                    var user = await _userManager.FindByEmailAsync(Input.Email);
                    var roles = await _userManager.GetRolesAsync(user);

                    _logger.LogInformation($"User {Input.Email} logged in with roles: {string.Join(", ", roles)}");

                    if (roles.Contains("Driver"))
                    {
                        _logger.LogInformation($"Redirecting driver {Input.Email} to /Driver/Dashboard");
                        return LocalRedirect("/Driver/Dashboard");
                    }
                    else
                    {
                        _logger.LogInformation($"Redirecting regular user {Input.Email} to {returnUrl}");
                        return LocalRedirect(returnUrl);
                    }
                }
                if (result.RequiresTwoFactor)
                {
                    return RedirectToPage("./LoginWith2fa", new { ReturnUrl = returnUrl, RememberMe = Input.RememberMe });
                }
                if (result.IsLockedOut)
                {
                    _logger.LogWarning("User account locked out.");
                    return RedirectToPage("./Lockout");
                }
                else
                {
                    // Track failed login attempt
                    _failedLogins.AddOrUpdate(
                        key,
                        (1, DateTime.UtcNow),
                        (_, existing) => (existing.Attempts + 1, DateTime.UtcNow)
                    );

                    var attempts = _failedLogins.TryGetValue(key, out var currentInfo) ? currentInfo.Attempts : 0;
                    var remainingAttempts = MaxAttempts - attempts;

                    if (remainingAttempts > 0)
                    {
                        ModelState.AddModelError(string.Empty, $"Invalid login attempt. You have {remainingAttempts} attempts remaining before a {LockoutMinutes}-minute lockout.");
                    }
                    else
                    {
                        ModelState.AddModelError(string.Empty, $"Too many failed attempts. Please try again in {LockoutMinutes} minutes.");
                    }
                    return Page();
                }
            }

            // If we got this far, something failed, redisplay form
            return Page();
        }

        private async Task<bool> VerifyTurnstileAsync(string token)
        {
            try
            {
                var client = _httpClientFactory.CreateClient();

                var form = new Dictionary<string, string>
                {
                    { "secret", TurnstileSecretKey },
                    { "response", token },
                    { "remoteip", HttpContext.Connection.RemoteIpAddress?.ToString() ?? string.Empty }
                };

                var response = await client.PostAsync(
                    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                    new FormUrlEncodedContent(form));

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("Turnstile verify call failed with status {StatusCode}", response.StatusCode);
                    return false;
                }

                var json = await response.Content.ReadAsStringAsync();
                var result = System.Text.Json.JsonSerializer.Deserialize<TurnstileVerifyResponse>(json);
                return result?.Success == true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error verifying Turnstile captcha");
                return false;
            }
        }

        private sealed class TurnstileVerifyResponse
        {
            [System.Text.Json.Serialization.JsonPropertyName("success")]
            public bool Success { get; set; }

            [System.Text.Json.Serialization.JsonPropertyName("error-codes")]
            public string[] ErrorCodes { get; set; }
        }
    }
}
