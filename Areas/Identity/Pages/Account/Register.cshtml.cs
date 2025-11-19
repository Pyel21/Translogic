// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
#nullable disable

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using System.Net.Http;
using Microsoft.Extensions.Configuration;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TransportHub.Areas.Identity.Pages.Account
{
    public class RegisterModel : PageModel
    {
        private readonly SignInManager<IdentityUser> _signInManager;
        private readonly UserManager<IdentityUser> _userManager;
        private readonly IUserStore<IdentityUser> _userStore;
        private readonly IUserEmailStore<IdentityUser> _emailStore;
        private readonly ILogger<RegisterModel> _logger;
        private readonly IEmailSender _emailSender;
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly IConfiguration _configuration;
        private const string SpecialEmail = "lancegarry24@gmail.com"; // only this email gets confirmation flow

        public RegisterModel(
            UserManager<IdentityUser> userManager,
            IUserStore<IdentityUser> userStore,
            SignInManager<IdentityUser> signInManager,
            ILogger<RegisterModel> logger,
            IEmailSender emailSender,
            IHttpClientFactory httpClientFactory,
            IConfiguration configuration)
        {
            _userManager = userManager;
            _userStore = userStore;
            _emailStore = GetEmailStore();
            _signInManager = signInManager;
            _logger = logger;
            _emailSender = emailSender;
            _httpClientFactory = httpClientFactory;
            _configuration = configuration;
        }

        [BindProperty]
        public InputModel Input { get; set; }

        public string ReturnUrl { get; set; }

        public IList<AuthenticationScheme> ExternalLogins { get; set; }

        // Expose Turnstile key to view
        public string TurnstileSiteKey => _configuration["Turnstile:SiteKey"];        
        private string TurnstileSecretKey => _configuration["Turnstile:SecretKey"];

        public class InputModel
        {
            [Required]
            [EmailAddress]
            [Display(Name = "Email")]
            public string Email { get; set; }

            [Required]
            [StringLength(100, ErrorMessage = "The {0} must be at least {2} and at max {1} characters long.", MinimumLength = 6)]
            [DataType(DataType.Password)]
            [Display(Name = "Password")]
            public string Password { get; set; }

            [DataType(DataType.Password)]
            [Display(Name = "Confirm password")]
            [Compare("Password", ErrorMessage = "The password and confirmation password do not match.")]
            public string ConfirmPassword { get; set; }
        }

        public async Task OnGetAsync(string returnUrl = null)
        {
            ReturnUrl = returnUrl;
            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();
        }

        public async Task<IActionResult> OnPostAsync(string returnUrl = null)
        {
            returnUrl ??= Url.Content("~/");
            ExternalLogins = (await _signInManager.GetExternalAuthenticationSchemesAsync()).ToList();

            // Verify Turnstile token before creating the user
            var token = Request.Form["cf-turnstile-response"].ToString();
            if (string.IsNullOrWhiteSpace(token))
            {
                ModelState.AddModelError(string.Empty, "Captcha validation is required.");
                return Page();
            }
            var captchaOk = await VerifyTurnstileAsync(token);
            if (!captchaOk)
            {
                ModelState.AddModelError(string.Empty, "Captcha verification failed. Please try again.");
                return Page();
            }

            if (ModelState.IsValid)
            {
                var user = CreateUser();

                await _userStore.SetUserNameAsync(user, Input.Email, CancellationToken.None);
                await _emailStore.SetEmailAsync(user, Input.Email, CancellationToken.None);
                var result = await _userManager.CreateAsync(user, Input.Password);

                if (result.Succeeded)
                {
                    _logger.LogInformation("User created a new account with password.");

                    // Only send confirmation email for the special email
                    if (string.Equals(Input.Email, SpecialEmail, StringComparison.OrdinalIgnoreCase))
                    {
                        var userId = await _userManager.GetUserIdAsync(user);
                        var code = await _userManager.GenerateEmailConfirmationTokenAsync(user);
                        code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(code));
                        var callbackUrl = Url.Page(
                            "/Account/ConfirmEmail",
                            pageHandler: null,
                            values: new { area = "Identity", userId = userId, code = code, returnUrl = "/Identity/Account/Login" },
                            protocol: Request.Scheme);

                        try
                        {
                            string emailTemplate = @"
                                <html>
                                <body style='font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;'>
                                    <div style='background-color: #f8f9fa; border-radius: 10px; padding: 20px; margin-bottom: 20px;'>
                                        <h2 style='color: #1a1a1a; margin-bottom: 20px; text-align: center;'>Welcome to TransLogic!</h2>
                                        <p style='margin-bottom: 15px;'>Please confirm this administrator email address by clicking the button below:</p>
                                        <div style='text-align: center; margin: 30px 0;'>
                                            <a href='{0}' style='background-color: #4a5568; color: white; padding: 12px 30px; text-decoration: none; border-radius: 5px; display: inline-block;'>Verify Email Address</a>
                                        </div>
                                        <p style='margin-bottom: 15px;'>If the button doesn't work, copy and paste this link into your browser:</p>
                                        <p style='margin-bottom: 15px; word-break: break-all;'><small>{0}</small></p>
                                        <hr style='border: none; border-top: 1px solid #eee; margin: 20px 0;'>
                                        <p style='text-align: center; font-size: 0.8em; color: #666;'>TransLogic Support Team</p>
                                    </div>
                                </body>
                                </html>";

                            string formattedEmail = string.Format(emailTemplate, HtmlEncoder.Default.Encode(callbackUrl));
                            await _emailSender.SendEmailAsync(Input.Email, "Confirm your TransLogic account", formattedEmail);
                            TempData["SuccessMessage"] = "Registration successful! Please confirm your email before logging in.";
                        }
                        catch (Exception ex)
                        {
                            _logger.LogError($"Error sending confirmation email: {ex.Message}");
                            TempData["SuccessMessage"] = "Registration successful, but sending confirmation email failed.";
                        }
                    }
                    else
                    {
                        // For all other users, no confirmation required
                        TempData["SuccessMessage"] = "Registration successful! You may now log in.";
                    }

                    return RedirectToPage("./Login");
                }
                foreach (var error in result.Errors)
                {
                    ModelState.AddModelError(string.Empty, error.Description);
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
                    { "secret", _configuration["Turnstile:SecretKey"] },
                    { "response", token },
                    { "remoteip", HttpContext.Connection.RemoteIpAddress?.ToString() ?? string.Empty }
                };

                var response = await client.PostAsync("https://challenges.cloudflare.com/turnstile/v0/siteverify", new FormUrlEncodedContent(form));
                if (!response.IsSuccessStatusCode) return false;

                var json = await response.Content.ReadAsStringAsync();
                var parsed = JsonSerializer.Deserialize<TurnstileVerifyResponse>(json);
                return parsed?.Success == true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Turnstile verification failed");
                return false;
            }
        }

        private sealed class TurnstileVerifyResponse
        {
            [JsonPropertyName("success")]
            public bool Success { get; set; }

            [JsonPropertyName("error-codes")]
            public string[] ErrorCodes { get; set; }
        }

        private IdentityUser CreateUser()
        {
            try
            {
                return Activator.CreateInstance<IdentityUser>();
            }
            catch
            {
                throw new InvalidOperationException($"Can't create an instance of '{nameof(IdentityUser)}'. " +
                    $"Ensure that '{nameof(IdentityUser)}' is not an abstract class and has a parameterless constructor, or alternatively " +
                    $"override the register page in /Areas/Identity/Pages/Account/Register.cshtml");
            }
        }

        private IUserEmailStore<IdentityUser> GetEmailStore()
        {
            if (!_userManager.SupportsUserEmail)
            {
                throw new NotSupportedException("The default UI requires a user store with email support.");
            }
            return (IUserEmailStore<IdentityUser>)_userStore;
        }
    }
}
