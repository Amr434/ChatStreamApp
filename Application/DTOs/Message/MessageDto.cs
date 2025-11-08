using ChatApp.Domain.Entities;
namespace Application.DTOs.Message
{
    public class MessageDto
    {
        public string Id { get; set; } = null!;
        public string ChatRoomId { get; set; } = null!;
        public string SenderId { get; set; } = null!;
        public string SenderName { get; set; } = null!;
        public string Content { get; set; } = null!;
        public bool IsEdited { get; set; }
        public bool IsDeleted { get; set; }
        public DateTime SentAt { get; set; }
        public DateTime? EditedAt { get; set; }
        public MessageType Type { get; set; }

        public string? ParentMessageId { get; set; }
    }
}
