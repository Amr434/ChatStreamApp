using Application.DTOs.Message;
using Application.Services.MessageService;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace API.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    [Authorize]
    public class MessageController : ControllerBase
    {
        private readonly IMessageService _messageService;
        private readonly ILogger<MessageController> _logger;
        public MessageController(IMessageService messageService, ILogger<MessageController> logger) 
        {
            _messageService = messageService;
            _logger = logger;
        }
        [HttpPost("send-message")]
        public async Task<IActionResult> SendMessageAsync([FromBody] SendMessageDto dto)
        {
            _logger.LogInformation("[MessageController] Received SendMessage request from SenderId: {SenderId}, ChatRoomId: {ChatRoomId}", dto?.SenderId, dto?.ChatRoomId);

            if (dto == null)
            {
                _logger.LogWarning("[MessageController] SendMessageAsync failed — DTO is null.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Request body cannot be null."
                });
            }

            var result = await _messageService.SendMessageAsync(dto);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] SendMessageAsync failed. Reason: {Reason}", result.Error);

                return BadRequest(new
                {
                    Success = false,
                    Message = result.Error ?? "Failed to send message."
                });
            }

            _logger.LogInformation("[MessageController] Message sent successfully. MessageId: {MessageId}", result.Value?.Id);

            return Ok(new
            {
                Success = true,
                Message = "Message sent successfully.",
                Data = result.Value
            });
        }

        [HttpGet("get-messages-by-chatroom/{chatRoomId}")]
        public async Task<IActionResult> GetMessagesByChatRoomIdAsync(string chatRoomId)
        {
            _logger.LogInformation("[MessageController] Received request to get messages for ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[MessageController] GetMessagesByChatRoomIdAsync failed — ChatRoomId is null or empty.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "ChatRoomId is required."
                });
            }

            var result = await _messageService.GetMessagesByChatRoomIdAsync(chatRoomId);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] Failed to get messages for ChatRoomId: {ChatRoomId}. Reason: {Reason}", chatRoomId, result.Error);

                return NotFound(new
                {
                    Success = false,
                    Message = result.Error ?? "No messages found for this chat room."
                });
            }

            _logger.LogInformation("[MessageController] Successfully retrieved {Count} messages for ChatRoomId: {ChatRoomId}",
                result.Value?.Count() ?? 0, chatRoomId);

            return Ok(new
            {
                Success = true,
                Message = "Messages retrieved successfully.",
                Data = result.Value
            });
        }

        [HttpGet("get-message-by-id/{messageId}")]
        public async Task<IActionResult> GetMessageByIdAsync(string messageId)
        {
            _logger.LogInformation("[MessageController] Received request to get message by ID: {MessageId}", messageId);

            if (string.IsNullOrWhiteSpace(messageId))
            {
                _logger.LogWarning("[MessageController] GetMessageByIdAsync failed — MessageId is null or empty.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "MessageId is required."
                });
            }

            var result = await _messageService.GetMessageByIdAsync(messageId);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] Failed to retrieve message with ID: {MessageId}. Reason: {Reason}", messageId, result.Error);

                return NotFound(new
                {
                    Success = false,
                    Message = result.Error ?? "Message not found."
                });
            }

            _logger.LogInformation("[MessageController] Successfully retrieved message with ID: {MessageId}", messageId);

            return Ok(new
            {
                Success = true,
                Message = "Message retrieved successfully.",
                Data = result.Value
            });
        }

        [HttpPut("edit-message")]
        public async Task<IActionResult> EditMessageAsync([FromBody] EditMessageDto dto)
        {
            _logger.LogInformation("[MessageController] Received request to edit message. MessageId: {MessageId}, SenderId: {SenderId}", dto?.MessageId, dto?.SenderId);

            if (dto is null)
            {
                _logger.LogWarning("[MessageController] EditMessageAsync failed — DTO is null.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Message data is required."
                });
            }

            var result = await _messageService.EditMessageAsync(dto);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] EditMessageAsync failed for MessageId: {MessageId}. Reason: {Reason}",
                    dto.MessageId, result.Error);

                return BadRequest(new
                {
                    Success = false,
                    Message = result.Error ?? "Failed to edit message."
                });
            }

            _logger.LogInformation("[MessageController] Message edited successfully. MessageId: {MessageId}", dto.MessageId);

            return Ok(new
            {
                Success = true,
                Message = "Message edited successfully.",
                Data = result.Value
            });
        }

        [HttpDelete("delete-message")]
        public async Task<IActionResult> DeleteMessageAsync([FromBody] DeleteMessageDto dto)
        {
            _logger.LogInformation("[MessageController] Received request to delete message. MessageId: {MessageId}, UserId: {UserId}", dto?.MessageId, dto?.UserId);

            if (dto is null)
            {
                _logger.LogWarning("[MessageController] DeleteMessageAsync failed — DTO is null.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Delete request data is required."
                });
            }

            var result = await _messageService.DeleteMessageAsync(dto);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] DeleteMessageAsync failed for MessageId: {MessageId}. Reason: {Reason}", dto.MessageId, result.Error);

                return BadRequest(new
                {
                    Success = false,
                    Message = result.Error ?? "Failed to delete message."
                });
            }

            _logger.LogInformation("[MessageController] Message deleted successfully. MessageId: {MessageId}", dto.MessageId);

            return Ok(new
            {
                Success = true,
                Message = "Message deleted successfully.",
                Data = result.Value
            });
        }

        [HttpPost("mark-as-delivered")]
        public async Task<IActionResult> MarkAsDelivered([FromBody] MarkAsDeliveredDto dto)
        {
            _logger.LogInformation("[MessageController] MarkAsDelivered called for MessageId: {MessageId}, UserId: {UserId}", dto?.MessageId, dto?.UserId);

            if (dto is null)
            {
                _logger.LogWarning("[MessageController] MarkAsDelivered called with null DTO.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Request body cannot be null."
                });
            }

            var result = await _messageService.MarkAsDeliveredAsync(dto.MessageId, dto.UserId);

            if (!result.Success)
            {
                _logger.LogWarning("[MessageController] Failed to mark message as delivered. Reason: {Reason}", result.Error);
                return BadRequest(new
                {
                    Success = false,
                    Message = result.Error
                });
            }

            _logger.LogInformation("[MessageController] Message {MessageId} successfully marked as delivered by User {UserId}", dto.MessageId, dto.UserId);

            return Ok(new
            {
                Success = true,
                Message = "Message marked as delivered successfully."
            });
        }


    }
}
