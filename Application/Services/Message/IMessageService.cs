using Application.Common.Model;
using Application.DTOs.Message;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Application.Services.MessageService
{
    public interface IMessageService
    {
        Task<Result<MessageDto>> SendMessageAsync(SendMessageDto dto);
        Task<Result<IEnumerable<MessageDto>>> GetMessagesByChatRoomIdAsync(string chatRoomId);
        Task<Result<MessageDto>> GetMessageByIdAsync(string messageId);
        Task<Result<MessageDto>> EditMessageAsync(EditMessageDto dto);
        Task<Result<bool>> DeleteMessageAsync(DeleteMessageDto dto);
        Task<Result<bool>> MarkAsDeliveredAsync(string MessageId,string UserId);
        Task<Result<bool>> MarkAsReadAsync(string messageId, string userId);
    }

}
