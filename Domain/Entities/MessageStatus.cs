using ChatApp.Infrastructure.Identity;
using System;

namespace ChatApp.Domain.Entities
{
    public class MessageStatus
    {
        public Guid MessageId { get; set; }
        public Message Message { get; set; } = null!;

        public Guid UserId { get; set; }
        public ApplicationUser User { get; set; } = null!;

        public bool IsDelivered { get; set; }   
        public bool IsRead { get; set; }
        public DateTime? ReadAt { get; set; }

        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    }
}
