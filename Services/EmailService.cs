using System;
using System.Net;
using System.Net.Mail;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.Extensions.Logging;

namespace TransportHub.Services
{
    // Implement both IEmailSender (Identity) and your own IEmailService interface
    public class EmailService : IEmailSender, IEmailService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<EmailService> _logger;

        public EmailService(IConfiguration configuration, ILogger<EmailService> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        // Satisfies both IEmailSender and IEmailService
        public async Task SendEmailAsync(string email, string subject, string htmlMessage)
        {
            var smtpUsername = _configuration["Email:SmtpUsername"];
            var smtpPassword = _configuration["Email:SmtpPassword"];
            var smtpHost = _configuration["Email:SmtpHost"];
            var fromEmail = _configuration["Email:FromEmail"];
            var fromName = _configuration["Email:FromName"];

            if (string.IsNullOrWhiteSpace(smtpUsername) || string.IsNullOrWhiteSpace(smtpPassword) ||
                string.IsNullOrWhiteSpace(smtpHost) || string.IsNullOrWhiteSpace(fromEmail))
            {
                throw new InvalidOperationException("SMTP settings are missing or incomplete in configuration.");
            }

            var portFromConfig = _configuration["Email:SmtpPort"];
            int port = 587;
            _ = int.TryParse(portFromConfig, out port);

            try
            {
                await SendUsingSmtpAsync(email, subject, htmlMessage, smtpHost, port, smtpUsername, smtpPassword, fromEmail, fromName);
            }
            catch (SmtpException ex)
            {
                _logger.LogWarning(ex, "SMTP send failed on {Host}:{Port}. Attempting fallback to SSL port 465.", smtpHost, port);
                await SendUsingSmtpAsync(email, subject, htmlMessage, smtpHost, 465, smtpUsername, smtpPassword, fromEmail, fromName);
            }
        }

        private async Task SendUsingSmtpAsync(string to, string subject, string htmlBody,
            string host, int port, string username, string password, string fromEmail, string fromName)
        {
            _logger.LogInformation("Sending email via {Host}:{Port} to {To}", host, port, to);

            using var client = new SmtpClient(host, port)
            {
                EnableSsl = true,
                DeliveryMethod = SmtpDeliveryMethod.Network,
                UseDefaultCredentials = false,
                Credentials = new NetworkCredential(username, password),
                Timeout = 5000
            };

            using var message = new MailMessage
            {
                From = new MailAddress(fromEmail, fromName),
                Subject = subject,
                Body = htmlBody,
                IsBodyHtml = true
            };
            message.To.Add(new MailAddress(to));

            try
            {
                await client.SendMailAsync(message);
                _logger.LogInformation("Email sent successfully to {To}", to);
            }
            catch (SmtpException ex)
            {
                _logger.LogError(ex, "SMTP send failed (Host={Host}, Port={Port}). Check username/password or sender verification.", host, port);
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error when sending email to {To}", to);
                throw;
            }
        }
    }
}
