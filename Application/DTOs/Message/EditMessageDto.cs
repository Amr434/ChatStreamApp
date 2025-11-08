
namespace Application.DTOs.Message
{
    public class EditMessageDto
    {
        public string MessageId { get; set; } = null!;
        public string SenderId { get; set; } = null!;
        public string NewContent { get; set; } = null!;
    }

}
