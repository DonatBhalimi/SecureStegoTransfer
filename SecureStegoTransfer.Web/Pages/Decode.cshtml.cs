using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SecureStegoTransfer.Core.Stego;

namespace SecureStegoTransfer.Web.Pages;

public class DecodeModel : PageModel
{
    [BindProperty] public IFormFile? StegoImage { get; set; }
    [BindProperty] public string Password { get; set; } = "";

    public string? Error { get; set; }
    public string? ExtractedMessage { get; set; }

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        try
        {
            if (StegoImage == null || StegoImage.Length == 0)
                throw new InvalidOperationException("Stego image is required.");

            if (!StegoImage.FileName.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Only PNG is supported.");

            if (string.IsNullOrWhiteSpace(Password))
                throw new InvalidOperationException("Password is required.");

            using var inputStream = StegoImage.OpenReadStream();
            using Image<Rgba32> img = await Image.LoadAsync<Rgba32>(inputStream);

            ExtractedMessage = SecureStegoService.Decode(img, Password);
            return Page();
        }
        catch (Exception ex)
        {
            Error = ex.Message;
            return Page();
        }
    }
}