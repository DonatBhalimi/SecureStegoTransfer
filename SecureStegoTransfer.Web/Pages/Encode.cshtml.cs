using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SixLabors.ImageSharp.Formats.Png;
using SecureStegoTransfer.Core.Stego;

namespace SecureStegoTransfer.Web.Pages;

public class EncodeModel : PageModel
{
    [BindProperty] public IFormFile? CoverImage { get; set; }
    [BindProperty] public string Message { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";

    public string? Error { get; set; }
    public string? Success { get; set; }

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        try
        {
            if (CoverImage == null || CoverImage.Length == 0)
                throw new InvalidOperationException("Cover image is required.");

            if (!CoverImage.FileName.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Only PNG is supported. Do not use JPEG.");

            if (string.IsNullOrWhiteSpace(Password))
                throw new InvalidOperationException("Password is required.");

            if (string.IsNullOrWhiteSpace(Message))
                throw new InvalidOperationException("Message is required.");

            using var inputStream = CoverImage.OpenReadStream();
            using Image<Rgba32> img = await Image.LoadAsync<Rgba32>(inputStream);

            using Image<Rgba32> stego = SecureStegoService.Encode(img, Password, Message);

            using var outMs = new MemoryStream();
            await stego.SaveAsync(outMs, new PngEncoder());
            byte[] bytes = outMs.ToArray();

            string outName = "stego.png";
            Success = "Stego image created successfully.";

            return File(bytes, "image/png", outName);
        }
        catch (Exception ex)
        {
            Error = ex.Message;
            return Page();
        }
    }
}