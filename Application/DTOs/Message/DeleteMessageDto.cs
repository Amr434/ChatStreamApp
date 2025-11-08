using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Application.DTOs.Message
{
    public class DeleteMessageDto
    {
        public string MessageId { get; set; } = null!;
        public string UserId { get; set; } = null!;
    }

}
