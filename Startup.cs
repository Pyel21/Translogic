using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;
using TransportHub.Data;
using TransportHub.Services;                 
using Microsoft.AspNetCore.Identity.UI.Services; 

namespace TransportHub
{
    public class Startup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.AddIdentity<IdentityUser, IdentityRole>(options =>
            {
                options.Password.RequireDigit = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireUppercase = true;
                options.Password.RequireNonAlphanumeric = true;
                options.Password.RequiredLength = 8;
                options.Password.RequiredUniqueChars = 1;

                // If you want to disable email confirmation for now while testing:
                // options.SignIn.RequireConfirmedAccount = false;
            })
            .AddEntityFrameworkStores<ApplicationDbContext>()
            .AddDefaultTokenProviders();

            // 🔐 Custom password validator
            services.AddTransient<IPasswordValidator<IdentityUser>, CustomPasswordValidator>();

            // 📧 Email services (SMTP2GO via EmailService)
            services.AddTransient<EmailService>();               // concrete class (optional)
            services.AddTransient<IEmailSender, EmailService>(); // used by Identity
            services.AddTransient<IEmailService, EmailService>(); // used by your own code

            // Make sure you also have MVC / Razor registered somewhere, e.g.:
            services.AddControllersWithViews();
            services.AddRazorPages();
        }

        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }
            else
            {
                app.UseExceptionHandler("/Home/Error");
                app.UseHsts();
            }

            app.UseHttpsRedirection();
            app.UseStaticFiles();

            app.UseRouting();

            app.UseAuthentication();
            app.UseAuthorization();

            app.UseEndpoints(endpoints =>
            {
                endpoints.MapControllerRoute(
                    name: "default",
                    pattern: "{controller=Home}/{action=Index}/{id?}");

                // If you're using Identity UI / Razor Pages:
                endpoints.MapRazorPages();
            });
        }
    }
}
