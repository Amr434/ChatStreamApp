using Application.DTOs.Message;
using Application.Services.MessageService;
using ChatApp.Domain.Entities;
using Microsoft.AspNetCore.SignalR;
using System.Threading.Tasks;

namespace ChatApp.API.Hubs
{
    public class ChatHub : Hub
    {
        private readonly IMessageService _messageService;

        public ChatHub(IMessageService messageService)
        {
            _messageService = messageService;
        }

        public async Task SendMessage(string chatRoomId, string senderId, string messageText,string clientMessageId)
        {
            // 1️⃣ Save message to DB using your existing logic
            var sendDto = new SendMessageDto
            {
                ChatRoomId = chatRoomId,
                SenderId = senderId,
                Content = messageText,
                ClientMessageId = clientMessageId
            };

            var result = await _messageService.SendMessageAsync(sendDto);

            if (!result.Success)
            {
                await Clients.Caller.SendAsync("Error", result.Error);
                return;
            }

            var message = result.Value;

            // 2️⃣ Broadcast message to everyone in the chat room
            await Clients.Group(chatRoomId)
                .SendAsync("ReceiveMessage", message.SenderId, message.Content, message.SentAt,result.Value.Id);
        }

        public async Task MarkMessageAsRead(string messageId, string userId, string chatRoomId)
        {
            if (string.IsNullOrWhiteSpace(messageId) || string.IsNullOrWhiteSpace(userId))
            {
                await Clients.Caller.SendAsync("Error", "MessageId and UserId are required.");
                return;
            }

            try
            {
                var result = await _messageService.MarkAsReadAsync(messageId, userId);

                if (!result.Success)
                {
                    await Clients.Caller.SendAsync("Error", result.Error);
                    return;
                }

                // Notify all users in the chat room, not globally
                await Clients.Group(chatRoomId).SendAsync("ReceiveRead", messageId, userId);
            }
            catch (Exception ex)
            {
                await Clients.Caller.SendAsync("Error", $"An error occurred while marking message as read: {ex.Message}");
            }
        }

        public async Task JoinRoom(string chatRoomId)
        {
            await Groups.AddToGroupAsync(Context.ConnectionId, chatRoomId);
        }

        public async Task LeaveRoom(string chatRoomId)
        {
            await Groups.RemoveFromGroupAsync(Context.ConnectionId, chatRoomId);
        }
    }
}
