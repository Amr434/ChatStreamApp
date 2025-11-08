using ChatApp.Domain.Entities;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Application.DTOs.Message
{
    public class SendMessageDto
    {
        public string ChatRoomId { get; set; } = null!;
        public string SenderId { get; set; } = null!;
        public string Content { get; set; } = null!;
        public MessageType Type { get; set; } = MessageType.Text;
        public string? ParentMessageId { get; set; }
        public string ClientMessageId { get; set; }
    }
}
