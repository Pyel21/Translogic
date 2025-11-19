#nullable disable
using System.ComponentModel.DataAnnotations;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace TransportHub.Areas.Identity.Pages.Account
{
    public class ResetPasswordModel : PageModel
    {
        private readonly UserManager<IdentityUser> _userManager;
        private readonly ILogger<ResetPasswordModel> _logger;

        public ResetPasswordModel(UserManager<IdentityUser> userManager, ILogger<ResetPasswordModel> logger)
        {
            _userManager = userManager;
            _logger = logger;
        }

        [BindProperty]
        public InputModel Input { get; set; }
        public bool PasswordResetSucceeded { get; set; }
        public bool InvalidLink { get; set; }

        public class InputModel
        {
            [Required]
            [EmailAddress]
            [Display(Name="Email Address")]
            public string Email { get; set; }

            [Required]
            [StringLength(100, ErrorMessage = "The {0} must be at least {2} and at max {1} characters long.", MinimumLength = 6)]
            [DataType(DataType.Password)]
            [Display(Name="New Password")]
            public string Password { get; set; }

            [DataType(DataType.Password)]
            [Display(Name="Confirm Password")]
            [Compare("Password", ErrorMessage = "The password and confirmation password do not match.")]
            public string ConfirmPassword { get; set; }

            public string Code { get; set; }
        }

        public IActionResult OnGet(string code = null, string email = null)
        {
            if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(email))
            {
                InvalidLink = true;
                return Page();
            }
            // decode code -> if bad, mark invalid
            try
            {
                var decoded = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(code));
                Input = new InputModel { Code = code, Email = email }; // keep encoded form for post
            }
            catch
            {
                InvalidLink = true;
            }
            return Page();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (!ModelState.IsValid)
            {
                return Page();
            }

            var user = await _userManager.FindByEmailAsync(Input.Email);
            if (user == null)
            {
                PasswordResetSucceeded = true;
                return Page();
            }

            if (string.IsNullOrWhiteSpace(Input.Code))
            {
                ModelState.AddModelError(string.Empty, "Reset code is missing.");
                return Page();
            }

            string decodedCode;
            try
            {
                decodedCode = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(Input.Code));
            }
            catch
            {
                ModelState.AddModelError(string.Empty, "Invalid or expired reset token.");
                return Page();
            }

            var result = await _userManager.ResetPasswordAsync(user, decodedCode, Input.Password);
            if (result.Succeeded)
            {
                PasswordResetSucceeded = true;
                _logger.LogInformation("Password reset succeeded for {Email}", Input.Email);
                return Page();
            }
            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error.Description);
            }
            return Page();
        }
    }
}
