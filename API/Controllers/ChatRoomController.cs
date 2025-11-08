using Application.Common.Model;
using Application.DTOs.Chat;
using Application.Services.Chat;
using ChatApp.Domain.Entities;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using System.Threading.Tasks;

namespace API.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    [Authorize]
    public class ChatRoomController : ControllerBase
    {
        private readonly IChatRoomService _chatRoomService;
        private readonly ILogger<ChatRoomController> _logger;   
        public ChatRoomController(IChatRoomService chatRoomService, ILogger<ChatRoomController> logger)
        {
            _chatRoomService = chatRoomService;
            _logger = logger;
        }
        [HttpPost("add-user-to-group")]
        public async Task<IActionResult> AddUserToGroupChatAsync([FromBody] AddUserToGroupChatDto dto)
        {
            _logger.LogInformation("[ChatController] AddUserToGroupChatAsync called with ChatRoomId: {ChatRoomId}, UserId: {UserId}", dto?.chatRoomId, dto?.userId);

            if (dto is null)
            {
                _logger.LogWarning("[ChatController] AddUserToGroupChatAsync failed — request body is null.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Request body cannot be null."
                });
            }

            if (string.IsNullOrWhiteSpace(dto.chatRoomId) || string.IsNullOrWhiteSpace(dto.userId))
            {
                _logger.LogWarning("[ChatController] AddUserToGroupChatAsync failed — ChatRoomId or UserId missing. ChatRoomId: {ChatRoomId}, UserId: {UserId}", dto.chatRoomId, dto.userId);
                return BadRequest(new
                {
                    Success = false,
                    Message = "ChatRoomId and UserId are required."
                });
            }

            try
            {
                var result = await _chatRoomService.AddUserToGroupChatAsync(dto);

                if (!result.Success)
                {
                    _logger.LogWarning("[ChatController] Failed to add user {UserId} to group chat {ChatRoomId}. Error: {Error}", dto.userId, dto.chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error
                    });
                }

                _logger.LogInformation("[ChatController] User {UserId} successfully added to group chat {ChatRoomId}.", dto.userId, dto.chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = result.Value ?? "User added successfully to the group chat."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatController] Unexpected error while adding user {UserId} to group chat {ChatRoomId}.", dto.userId, dto.chatRoomId);
                return StatusCode(StatusCodes.Status500InternalServerError, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while adding the user to the group chat."
                });
            }
        }

        [HttpPost("create-group-chat")]
        public async Task<IActionResult> CreateGroupChatAsync([FromBody] CreateGroupChatDto dto)
        {
            _logger.LogInformation("[ChatController] CreateGroupChatAsync called with Name: {GroupName}, CreatorId: {CreatorId}", dto?.Name, dto?.CreatorId);

            if (dto is null)
            {
                _logger.LogWarning("[ChatController] CreateGroupChatAsync failed — request body is null.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Request body cannot be null."
                });
            }

            try
            {
                var result = await _chatRoomService.CreateGroupChatAsync(dto);

                if (!result.Success)
                {
                    _logger.LogWarning("[ChatController] Failed to create group chat '{GroupName}' by CreatorId {CreatorId}. Error: {Error}", dto.Name, dto.CreatorId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "An error occurred while creating the group chat."
                    });
                }

                _logger.LogInformation("[ChatController] Group chat '{GroupName}' created successfully by CreatorId {CreatorId}.", dto.Name, dto.CreatorId);

                return Ok(new
                {
                    Success = true,
                    Message = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatController] Unexpected error while creating group chat '{GroupName}' by CreatorId {CreatorId}.", dto?.Name, dto?.CreatorId);
                return StatusCode(StatusCodes.Status500InternalServerError, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while creating the group chat."
                });
            }
        }

        [HttpDelete("delete-chat-room/{chatRoomId}")]
        public async Task<IActionResult> DeleteChatRoom(string chatRoomId)
        {
            _logger.LogInformation("[ChatController] DeleteChatRoom called with ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrEmpty(chatRoomId))
            {
                _logger.LogWarning("[ChatController] DeleteChatRoom failed — ChatRoomId is null or empty.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "ChatRoomId cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.DeleteChatRoomAsync(chatRoomId);

                if (!result.Success)
                {
                    _logger.LogWarning("[ChatController] Failed to delete ChatRoom with ID {ChatRoomId}. Error: {Error}", chatRoomId, result.Error);
                    return NotFound(new
                    {
                        Success = false,
                        Message = result.Error
                    });
                }

                _logger.LogInformation("[ChatController] ChatRoom with ID {ChatRoomId} deleted successfully.", chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = result.Value ?? "Chat Room deleted successfully."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatController] Unexpected error while deleting ChatRoom with ID {ChatRoomId}.", chatRoomId);
                return StatusCode(StatusCodes.Status500InternalServerError, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while deleting the chat room."
                });
            }
        }

        [HttpPost("demote-user-from-admin")]
        public async Task<IActionResult> DemoteUserFromAdminAsync(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatController] DemoteUserFromAdminAsync called with ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatController] DemoteUserFromAdminAsync failed — ChatRoomId or UserId is null or empty.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Chat room ID and user ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.DemoteUserFromAdminAsync(chatRoomId, userId);

                if (!result.Success)
                {
                    _logger.LogWarning("[ChatController] Failed to demote user {UserId} from admin in ChatRoom {ChatRoomId}. Error: {Error}", userId, chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "An error occurred while demoting the user."
                    });
                }

                _logger.LogInformation("[ChatController] User {UserId} successfully demoted from admin in ChatRoom {ChatRoomId}.", userId, chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = result.Value ?? "User has been successfully demoted from admin."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatController] Unexpected error while demoting user {UserId} from admin in ChatRoom {ChatRoomId}.", userId, chatRoomId);
                return StatusCode(StatusCodes.Status500InternalServerError, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while demoting the user from admin."
                });
            }
        }

        [HttpGet("user/{userId}/chatrooms")]
        public async Task<IActionResult> GetAllChatRoomsForUserAsync(string userId)
        {
            _logger.LogInformation("Starting retrieval of chat rooms for user {UserId}", userId);

            if (string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("GetAllChatRoomsForUserAsync called with null or empty userId.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "User ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.GetAllChatRoomsForUserAsync(userId);

                if (!result.Success)
                {
                    _logger.LogError("Failed to retrieve chat rooms for user {UserId}. Error: {Error}", userId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to retrieve chat rooms for the user."
                    });
                }

                _logger.LogInformation("Successfully retrieved {Count} chat rooms for user {UserId}.",
                    result.Value?.Count() ?? 0, userId);

                return Ok(new
                {
                    Success = true,
                    ChatRooms = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "An exception occurred while retrieving chat rooms for user {UserId}", userId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while retrieving chat rooms."
                });
            }
        }

        [HttpGet("chatroom/{chatRoomId}")]
        public async Task<IActionResult> GetChatById(string chatRoomId)
        {
            _logger.LogInformation("Starting retrieval of chat room with ID {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("GetChatById called with null or empty ChatRoomId.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Chat Room ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.GetChatRoomByIdAsync(chatRoomId);

                if (!result.Success)
                {
                    _logger.LogError("Failed to retrieve chat room {ChatRoomId}. Error: {Error}", chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Error = result.Error
                    });
                }

                _logger.LogInformation("Successfully retrieved chat room with ID {ChatRoomId}", chatRoomId);

                return Ok(new
                {
                    Success = true,
                    ChatRoom = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "An exception occurred while retrieving chat room {ChatRoomId}", chatRoomId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while retrieving the chat room."
                });
            }
        }

        [HttpGet("chatroom/{chatRoomId}/members")]
        public async Task<IActionResult> GetGroupChatMembersAsync(string chatRoomId)
        {
            _logger.LogInformation("[ChatRoomController] Starting retrieval of group chat members for chat room {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[ChatRoomController] GetGroupChatMembersAsync called with null or empty chatRoomId.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Chat room ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.GetChatRoomByIdAsync(chatRoomId);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to retrieve members for chat room {ChatRoomId}. Error: {Error}", chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to retrieve chat room members."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully retrieved {Count} members for chat room {ChatRoomId}.",
                    result.Value?.Members?.Count ?? 0, chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Group = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] An exception occurred while retrieving members for chat room {ChatRoomId}", chatRoomId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while retrieving chat room members."
                });
            }
        }
        [HttpGet("user/{userId}/recent-chats")]
        public async Task<IActionResult> GetRecentChatsAsync(string userId, [FromQuery] int limit = 10)
        {
            _logger.LogInformation("[ChatRoomController] Starting retrieval of recent chats for user {UserId} with limit {Limit}", userId, limit);

            if (string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatRoomController] GetRecentChatsAsync called with null or empty userId.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "User ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.GetRecentChatsAsync(userId, limit);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to retrieve recent chats for user {UserId}. Error: {Error}", userId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to retrieve recent chats."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully retrieved {Count} recent chats for user {UserId}.",
                    result.Value?.Count() ?? 0, userId);

                return Ok(new
                {
                    Success = true,
                    RecentChats = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] An exception occurred while retrieving recent chats for user {UserId}", userId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while retrieving recent chats."
                });
            }
        }

        [HttpPost("chatroom/{chatRoomId}/promote/{userId}")]
        public async Task<IActionResult> PromoteUserToAdmin(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatRoomController] Attempting to promote user {UserId} to admin in chat room {ChatRoomId}", userId, chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatRoomController] PromoteUserToAdmin called with null or empty chatRoomId or userId. ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);
                return BadRequest(new
                {
                    Success = false,
                    Error = "Chat room ID or User ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.PromoteUserToAdminAsync(chatRoomId, userId);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to promote user {UserId} in chat room {ChatRoomId}. Error: {Error}", userId, chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "An error occurred while promoting the user."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully promoted user {UserId} to admin in chat room {ChatRoomId}", userId, chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = "User has been promoted successfully."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Exception occurred while promoting user {UserId} to admin in chat room {ChatRoomId}", userId, chatRoomId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while promoting the user."
                });
            }
        }

        [HttpDelete("chatroom/{chatRoomId}/remove/{userId}")]
        public async Task<IActionResult> RemoveUserFromGroupChat(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatRoomController] Attempting to remove user {UserId} from chat room {ChatRoomId}", userId, chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatRoomController] RemoveUserFromGroupChat called with null or empty chatRoomId or userId. ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);
                return BadRequest(new
                {
                    Success = false,
                    Message = "Chat room ID and User ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.RemoveUserFromGroupChatAsync(chatRoomId, userId);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to remove user {UserId} from chat room {ChatRoomId}. Error: {Error}", userId, chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to remove user."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully removed user {UserId} from chat room {ChatRoomId}", userId, chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = "User removed successfully."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Exception occurred while removing user {UserId} from chat room {ChatRoomId}", userId, chatRoomId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while removing the user."
                });
            }
        }

        [HttpGet("user/{userId}/search-chatrooms")]
        public async Task<ActionResult<IEnumerable<ChatRoomListDto>>> SearchChatRoomsAsync(string keyword, string userId)
        {
            _logger.LogInformation("[ChatRoomController] Starting search for chat rooms with keyword '{Keyword}' for user {UserId}", keyword, userId);

            if (string.IsNullOrWhiteSpace(keyword) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatRoomController] SearchChatRoomsAsync called with null or empty keyword or userId. Keyword: '{Keyword}', UserId: {UserId}", keyword, userId);
                return BadRequest(new
                {
                    Success = false,
                    Message = "User ID and keyword cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.SearchChatRoomsAsync(keyword, userId);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to search chat rooms for user {UserId} with keyword '{Keyword}'. Error: {Error}", userId, keyword, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to search chat rooms."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully found {Count} chat rooms for user {UserId} with keyword '{Keyword}'",
                    result.Value?.Count() ?? 0, userId, keyword);

                return Ok(new
                {
                    Success = true,
                    ChatRooms = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Exception occurred while searching chat rooms for user {UserId} with keyword '{Keyword}'", userId, keyword);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while searching chat rooms."
                });
            }
        }

        [HttpPost("chatroom/{chatRoomId}/set-last-message/{messageId}")]
        public async Task<IActionResult> SetLastMessageAsync(string chatRoomId, string messageId)
        {
            _logger.LogInformation("[ChatRoomController] Attempting to set last message {MessageId} for chat room {ChatRoomId}", messageId, chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(messageId))
            {
                _logger.LogWarning("[ChatRoomController] SetLastMessageAsync called with null or empty chatRoomId or messageId. ChatRoomId: {ChatRoomId}, MessageId: {MessageId}", chatRoomId, messageId);
                return BadRequest(new
                {
                    Success = false,
                    Message = "Chat room ID and message ID cannot be null or empty."
                });
            }

            try
            {
                var result = await _chatRoomService.SetLastMessageAsync(chatRoomId, messageId);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to set last message {MessageId} for chat room {ChatRoomId}. Error: {Error}", messageId, chatRoomId, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "Failed to set the last message."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully set last message {MessageId} for chat room {ChatRoomId}", messageId, chatRoomId);

                return Ok(new
                {
                    Success = true,
                    Message = "Last message set successfully."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Exception occurred while setting last message {MessageId} for chat room {ChatRoomId}", messageId, chatRoomId);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while setting the last message."
                });
            }
        }

        [HttpPut("chatroom/update")]
        public async Task<IActionResult> UpdateChatRoomAsync([FromBody] UpdateChatRoomDto dto)
        {
            _logger.LogInformation("[ChatRoomController] Attempting to update chat room with data: {@Dto}", dto);

            if (dto is null)
            {
                _logger.LogWarning("[ChatRoomController] UpdateChatRoomAsync called with null request body.");
                return BadRequest(new
                {
                    Success = false,
                    Message = "Request body cannot be null."
                });
            }

            try
            {
                var result = await _chatRoomService.UpdateChatRoomAsync(dto);

                if (!result.Success)
                {
                    _logger.LogError("[ChatRoomController] Failed to update chat room. Error: {Error}", result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error ?? "An error occurred while updating the chat room."
                    });
                }

                _logger.LogInformation("[ChatRoomController] Chat room updated successfully");

                return Ok(new
                {
                    Success = true,
                    Message = "Chat room updated successfully."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Exception occurred while updating chat room");
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while updating the chat room."
                });
            }
        }

        [HttpPost("create-private-chat")]
        public async Task<IActionResult> CreatePrivateChat(string user1Id, string user2Id)
        {
            _logger.LogInformation("[ChatRoomController] Starting CreatePrivateChat between User1: {User1Id} and User2: {User2Id}", user1Id, user2Id);

            if (string.IsNullOrEmpty(user1Id) || string.IsNullOrEmpty(user2Id))
            {
                _logger.LogWarning("[ChatRoomController] CreatePrivateChat failed: One or both user IDs are null or empty. User1: {User1Id}, User2: {User2Id}", user1Id, user2Id);
                return BadRequest(new
                {
                    Success = false,
                    Message = "User IDs cannot be null or empty."
                });
            }

            try
            {
                _logger.LogInformation("[ChatRoomController] Calling ChatRoomService.CreatePrivateChatAsync for users {User1Id} and {User2Id}", user1Id, user2Id);

                var result = await _chatRoomService.CreatePrivateChatAsync(user1Id, user2Id);

                if (!result.Success)
                {
                    _logger.LogWarning("[ChatRoomController] Failed to create private chat between users {User1Id} and {User2Id}. Reason: {Error}", user1Id, user2Id, result.Error);
                    return BadRequest(new
                    {
                        Success = false,
                        Message = result.Error
                    });
                }

                _logger.LogInformation("[ChatRoomController] Successfully created private chat between users {User1Id} and {User2Id}", user1Id, user2Id);

                return Ok(new
                {
                    Success = true,
                    ChatRoom = result.Value
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomController] Unexpected error while creating private chat between users {User1Id} and {User2Id}. Exception: {MessageService}", user1Id, user2Id, ex.Message);
                return StatusCode(500, new
                {
                    Success = false,
                    Message = "An unexpected error occurred while creating the private chat."
                });
            }
            finally
            {
                _logger.LogInformation("[ChatRoomController] Finished processing CreatePrivateChat request for User1: {User1Id} and User2: {User2Id}", user1Id, user2Id);
            }
        }
    }
}
