using Application.Common.Model;
using Application.DTOs.Message;
using Application.Interfaces;
using AutoMapper;
using AutoMapper.QueryableExtensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ChatApp.Domain.Entities;
using Microsoft.IdentityModel.Tokens;

namespace Application.Services.MessageService
{
    public class MessageService : IMessageService
    {
        private readonly IMapper _mapper;
        private readonly IUnitOfWork _unitOfWork;
        private readonly ILogger _logger;
        public MessageService(IUnitOfWork unitOfWork, ILogger<MessageService> logger, IMapper mapper)
        {
            _unitOfWork = unitOfWork;
            _logger = logger;
            _mapper = mapper;
        }
        public async Task<Result<bool>> DeleteMessageAsync(DeleteMessageDto dto)
        {
            _logger.LogInformation("[MessageService] Starting DeleteMessageAsync with UserId: {UserId}, MessageId: {MessageId}", dto?.UserId, dto?.MessageId);

            if (dto == null || string.IsNullOrWhiteSpace(dto.UserId) || string.IsNullOrWhiteSpace(dto.MessageId))
            {
                _logger.LogWarning("[MessageService] DeleteMessageAsync failed — DTO or parameters are null or empty.");
                return Result<bool>.Failure("All data are required.");
            }

            if (!Guid.TryParse(dto.UserId, out var userIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid UserId format: {UserId}", dto.UserId);
                return Result<bool>.Failure($"Invalid UserId: {dto.UserId}");
            }

            if (!Guid.TryParse(dto.MessageId, out var messageIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid MessageId format: {MessageId}", dto.MessageId);
                return Result<bool>.Failure($"Invalid MessageId: {dto.MessageId}");
            }

            var userExists = await _unitOfWork.Users.ExistsAsync(dto.UserId);
            if (!userExists)
            {
                _logger.LogWarning("[MessageService] User not found for UserId: {UserId}", dto.UserId);
                return Result<bool>.Failure("User not found.");
            }

            var message = await _unitOfWork.MessageRepository.GetAsync(m => m.Id == messageIdGuid&&m.IsDeleted==true);
            if (message == null)
            {
                _logger.LogWarning("[MessageService] Message not found for MessageId: {MessageId}", dto.MessageId);
                return Result<bool>.Failure("MessageService not found.");
            }

            if (message.SenderId != userIdGuid)
            {
                _logger.LogWarning("[MessageService] User {UserId} attempted to delete message {MessageId} that they do not own.", dto.UserId, dto.MessageId);
                return Result<bool>.Failure("You are not authorized to delete this message.");
            }

            message.IsDeleted = true;
            message.DeletedAt = DateTime.UtcNow;

            var changes = await _unitOfWork.SaveChangesAsync();

            if (changes == 0)
            {
                _logger.LogError("[MessageService] DeleteMessageAsync failed — no DB changes saved for MessageId: {MessageId}", dto.MessageId);
                return Result<bool>.Failure("Failed to save changes to the database.");
            }

            _logger.LogInformation("[MessageService] Successfully deleted message {MessageId} by user {UserId}", dto.MessageId, dto.UserId);
            return Result<bool>.SuccessResult(true);
        }

        public async Task<Result<MessageDto>> EditMessageAsync(EditMessageDto dto)
        {
            _logger.LogInformation("[MessageService] Starting EditMessageAsync with UserId: {UserId}, MessageId: {MessageId}", dto?.SenderId, dto?.MessageId);

            if (dto == null || string.IsNullOrWhiteSpace(dto.MessageId) || string.IsNullOrWhiteSpace(dto.SenderId))
            {
                _logger.LogWarning("[MessageService] EditMessageAsync failed — DTO or parameters are null or empty.");
                return Result<MessageDto>.Failure("All data are required.");
            }

            if (!Guid.TryParse(dto.MessageId, out var messageIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid MessageId format: {MessageId}", dto.MessageId);
                return Result<MessageDto>.Failure($"Invalid MessageId: {dto.MessageId}");
            }

            var userExists = await _unitOfWork.Users.ExistsAsync(dto.SenderId);
            if (!userExists)
            {
                _logger.LogWarning("[MessageService] User not found for UserId: {UserId}", dto.SenderId);
                return Result<MessageDto>.Failure("User not found.");
            }

            var message = await _unitOfWork.MessageRepository.GetAsync(x => x.Id == messageIdGuid&&x.IsDeleted==false);
            if (message == null)
            {
                _logger.LogWarning("[MessageService] MessageService not found for MessageId: {MessageId}", dto.MessageId);
                return Result<MessageDto>.Failure("MessageService not found.");
            }

            if (message.SenderId != Guid.Parse(dto.SenderId))
            {
                _logger.LogWarning("[MessageService] Unauthorized edit attempt by UserId: {UserId} on MessageId: {MessageId}", dto.SenderId, dto.MessageId);
                return Result<MessageDto>.Failure("You are not authorized to edit this message.");
            }

            if (string.IsNullOrWhiteSpace(dto.NewContent))
            {
                _logger.LogWarning("[MessageService] Empty message content received for MessageId: {MessageId}", dto.MessageId);
                return Result<MessageDto>.Failure("MessageService content cannot be empty.");
            }

            message.Content = dto.NewContent.Trim();
            message.EditedAt = DateTime.UtcNow;
            message.IsEdited = true;

            await _unitOfWork.MessageRepository.UpdateAsync(message);
            var changes = await _unitOfWork.SaveChangesAsync();

            if (changes == 0)
            {
                _logger.LogError("[MessageService] EditMessageAsync failed — no DB changes saved for MessageId: {MessageId}", dto.MessageId);
                return Result<MessageDto>.Failure("Failed to save changes to the database.");
            }

            var messageDto = _mapper.Map<MessageDto>(message);
            _logger.LogInformation("[MessageService] Successfully edited message {MessageId} by user {UserId}", dto.MessageId, dto.SenderId);

            return Result<MessageDto>.SuccessResult(messageDto);
        }

        public async Task<Result<MessageDto>> GetMessageByIdAsync(string messageId)
        {
            _logger.LogInformation("[MessageService] Starting GetMessageByIdAsync with MessageId: {MessageId}", messageId);

            if (string.IsNullOrWhiteSpace(messageId))
            {
                _logger.LogWarning("[MessageService] GetMessageByIdAsync failed — messageId is null or empty.");
                return Result<MessageDto>.Failure("MessageId is required.");
            }

            if (!Guid.TryParse(messageId, out var messageIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid MessageId format: {MessageId}", messageId);
                return Result<MessageDto>.Failure($"Invalid MessageId: {messageId}");
            }

            var message = await _unitOfWork.MessageRepository
                .Query()
                .Where(x => x.Id == messageIdGuid&&x.IsDeleted==false)
                .ProjectTo<MessageDto>(_mapper.ConfigurationProvider)
                .FirstOrDefaultAsync();

            if (message is null)
            {
                _logger.LogWarning("[MessageService] MessageService not found for MessageId: {MessageId}", messageId);
                return Result<MessageDto>.Failure("MessageService not found.");
            }

            _logger.LogInformation("[MessageService] Successfully retrieved message {MessageId}", messageId);
            return Result<MessageDto>.SuccessResult(message);
        }


        public async Task<Result<IEnumerable<MessageDto>>> GetMessagesByChatRoomIdAsync(string chatRoomId)
        {
            _logger.LogInformation("[MessageService] Starting GetMessagesByChatRoomIdAsync with ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[MessageService] GetMessagesByChatRoomIdAsync failed — ChatRoomId is null or empty.");
                return Result<IEnumerable<MessageDto>>.Failure("ChatRoomId is required.");
            }

            if (!Guid.TryParse(chatRoomId, out var chatRoomIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid ChatRoomId format: {ChatRoomId}", chatRoomId);
                return Result<IEnumerable<MessageDto>>.Failure($"Invalid ChatRoomId: {chatRoomId}");
            }

            var chatRoomExists = await _unitOfWork.ChatRoomRepository.ExistsAsync(x=>x.Id==chatRoomIdGuid);
            if (!chatRoomExists)
            {
                _logger.LogWarning("[MessageService] ChatRoom not found for ChatRoomId: {ChatRoomId}", chatRoomId);
                return Result<IEnumerable<MessageDto>>.Failure("Chat room not found.");
            }

            var messages = await _unitOfWork.MessageRepository
                .Query()
                .Where(m => m.ChatRoomId == chatRoomIdGuid && m.IsDeleted==false)
                .ProjectTo<MessageDto>(_mapper.ConfigurationProvider)
                .ToListAsync();

            if (messages == null || !messages.Any())
            {
                _logger.LogInformation("[MessageService] No messages found for ChatRoomId: {ChatRoomId}", chatRoomId);
                return Result<IEnumerable<MessageDto>>.SuccessResult(Enumerable.Empty<MessageDto>());
            }

            _logger.LogInformation("[MessageService] Successfully retrieved {Count} messages for ChatRoomId: {ChatRoomId}", messages.Count, chatRoomId);
            return Result<IEnumerable<MessageDto>>.SuccessResult(messages);
        }



        public async Task<Result<MessageDto>> SendMessageAsync(SendMessageDto dto)
        {
            _logger.LogInformation("[MessageService] Starting SendMessageAsync for ChatRoomId: {ChatRoomId}, SenderId: {SenderId}", dto?.ChatRoomId, dto?.SenderId);

            if (dto == null)
            {
                _logger.LogWarning("[MessageService] SendMessageAsync failed — DTO is null.");
                return Result<MessageDto>.Failure("Message data is required.");
            }

            try
            {
                // ✅ Basic Validation
                if (string.IsNullOrWhiteSpace(dto.SenderId) || string.IsNullOrWhiteSpace(dto.ChatRoomId))
                {
                    _logger.LogWarning("[MessageService] SenderId or ChatRoomId is empty.");
                    return Result<MessageDto>.Failure("SenderId and ChatRoomId are required.");
                }

                if (string.IsNullOrWhiteSpace(dto.ClientMessageId))
                {
                    _logger.LogWarning("[MessageService] Missing ClientMessageId for SenderId {SenderId}", dto.SenderId);
                    return Result<MessageDto>.Failure("ClientMessageId is required to prevent duplicate messages.");
                }

                // ✅ GUID parsing & validation
                if (!Guid.TryParse(dto.SenderId, out var senderIdGuid))
                {
                    _logger.LogWarning("[MessageService] Invalid SenderId format: {SenderId}", dto.SenderId);
                    return Result<MessageDto>.Failure("Invalid SenderId format.");
                }

                if (!Guid.TryParse(dto.ChatRoomId, out var chatRoomIdGuid))
                {
                    _logger.LogWarning("[MessageService] Invalid ChatRoomId format: {ChatRoomId}", dto.ChatRoomId);
                    return Result<MessageDto>.Failure("Invalid ChatRoomId format.");
                }

                if (!string.IsNullOrWhiteSpace(dto.ParentMessageId) && !Guid.TryParse(dto.ParentMessageId, out _))
                {
                    _logger.LogWarning("[MessageService] Invalid ParentMessageId Format {ParentMessageId}", dto.ParentMessageId);
                    return Result<MessageDto>.Failure($"Invalid ParentMessageId format: {dto.ParentMessageId}");
                }

                // ✅ User existence check
                var user = await _unitOfWork.Users.GetAsync(u => u.Id == senderIdGuid);
                if (user == null)
                {
                    _logger.LogWarning("[MessageService] Sender not found: {SenderId}", dto.SenderId);
                    return Result<MessageDto>.Failure("Sender not found.");
                }

                // ✅ Chat room existence check
                var isChatRoomExists = await _unitOfWork.ChatRoomRepository.ExistsAsync(c => c.Id == chatRoomIdGuid);
                if (!isChatRoomExists)
                {
                    _logger.LogWarning("[MessageService] ChatRoom not found: {ChatRoomId}", dto.ChatRoomId);
                    return Result<MessageDto>.Failure("Chat room not found.");
                }

                // ✅ Membership validation
                var isUserInChatRoom = await _unitOfWork.ChatRoomRepository
                    .ExistsAsync(uc => uc.UserChats.Any(d => d.UserId == senderIdGuid && d.ChatRoomId == chatRoomIdGuid));

                if (!isUserInChatRoom)
                {
                    _logger.LogWarning("[MessageService] User {SenderId} not part of ChatRoom {ChatRoomId}", dto.SenderId, dto.ChatRoomId);
                    return Result<MessageDto>.Failure("User is not a member of this chat room.");
                }

                // ✅ Message content validation
                if (string.IsNullOrWhiteSpace(dto.Content))
                {
                    _logger.LogWarning("[MessageService] Message content is empty for SenderId {SenderId}", dto.SenderId);
                    return Result<MessageDto>.Failure("Message content is required.");
                }

                // ✅ Idempotency check
                var isAlreadySent = await _unitOfWork.MessageRepository.ExistsAsync(x => x.ClientMessageId == dto.ClientMessageId);
                if (isAlreadySent)
                {
                    _logger.LogWarning("[MessageService] Duplicate message detected. ClientMessageId: {ClientMessageId}, SenderId: {SenderId}", dto.ClientMessageId, dto.SenderId);
                    return Result<MessageDto>.Failure("Message already sent.");
                }

                // ✅ Mapping & persistence
                var message = _mapper.Map<Message>(dto);
                message.Id = Guid.NewGuid();
                message.SentAt = DateTime.UtcNow;

                await _unitOfWork.MessageRepository.AddAsync(message);
                var changes = await _unitOfWork.SaveChangesAsync();

                if (changes == 0)
                {
                    _logger.LogError("[MessageService] No changes saved for ChatRoomId: {ChatRoomId}", dto.ChatRoomId);
                    return Result<MessageDto>.Failure("Failed to send message.");
                }

                // ✅ Return DTO
                var messageDto = _mapper.Map<MessageDto>(message);
                messageDto.SenderName = user.UserName;

                _logger.LogInformation("[MessageService] Message sent successfully. MessageId: {MessageId}, ChatRoomId: {ChatRoomId}, SenderId: {SenderId}",
                    message.Id, dto.ChatRoomId, dto.SenderId);

                return Result<MessageDto>.SuccessResult(messageDto);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[MessageService] Exception while sending message for SenderId {SenderId}: {Error}", dto.SenderId, ex.Message);
                return Result<MessageDto>.Failure("An unexpected error occurred while sending the message.");
            }
        }

        public async Task<Result<bool>> MarkAsDeliveredAsync(string messageId, string userId)
        {
            _logger.LogInformation("[MessageService] Starting MarkAsDeliveredAsync for MessageId: {MessageId}, UserId: {UserId}", messageId, userId);

            // --- Step 1. Validate input ---
            if (string.IsNullOrWhiteSpace(messageId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[MessageService] MarkAsDeliveredAsync failed — MessageId or UserId is null or empty.");
                return Result<bool>.Failure("MessageId and UserId are required.");
            }

            // --- Step 2. Parse GUIDs ---
            if (!Guid.TryParse(messageId, out var messageIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid MessageId format: {MessageId}", messageId);
                return Result<bool>.Failure("Invalid MessageId format.");
            }

            if (!Guid.TryParse(userId, out var userIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid UserId format: {UserId}", userId);
                return Result<bool>.Failure("Invalid UserId format.");
            }

            try
            {
                // --- Step 3. Verify user exists ---
                var isUserExists = await _unitOfWork.Users.ExistsAsync(u => u.Id == userIdGuid);
                if (!isUserExists)
                {
                    _logger.LogWarning("[MessageService] MarkAsDeliveredAsync failed — User not found: {UserId}", userId);
                    return Result<bool>.Failure("User not found.");
                }

                // --- Step 4. Retrieve message ---
                var message = await _unitOfWork.MessageRepository.GetAsync(m => m.Id == messageIdGuid);
                if (message is null)
                {
                    _logger.LogWarning("[MessageService] MarkAsDeliveredAsync failed — Message not found: {MessageId}", messageId);
                    return Result<bool>.Failure("Message not found.");
                }

                // --- Step 5. Update message delivery status ---
                if (message.IsDeliverd)
                {
                    _logger.LogInformation("[MessageService] Message {MessageId} already marked as delivered.", messageId);
                    return Result<bool>.SuccessResult(true);
                }

                message.IsDeliverd = true;
                message.DeliveredAt = DateTime.UtcNow;

                await _unitOfWork.MessageRepository.UpdateAsync(message);
                int changes = await _unitOfWork.SaveChangesAsync();

                if (changes == 0)
                {
                    _logger.LogError("[MessageService] MarkAsDeliveredAsync failed — No changes were saved for MessageId: {MessageId}", messageId);
                    return Result<bool>.Failure("Failed to mark message as delivered.");
                }

                _logger.LogInformation("[MessageService] Message {MessageId} successfully marked as delivered by User {UserId}", messageId, userId);
                return Result<bool>.SuccessResult(true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[MessageService] Exception occurred in MarkAsDeliveredAsync for MessageId: {MessageId}, UserId: {UserId}. Error: {Error}", messageId, userId, ex.Message);
                return Result<bool>.Failure("An unexpected error occurred while marking message as delivered.");
            }
        }

        public async Task<Result<bool>> MarkAsReadAsync(string messageId, string userId)
        {
            _logger.LogInformation("[MessageService] Starting MarkAsReadAsync for MessageId: {MessageId}, UserId: {UserId}", messageId, userId);

            if (string.IsNullOrWhiteSpace(messageId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[MessageService] MarkAsReadAsync failed — messageId or userId is null or empty.");
                return Result<bool>.Failure("MessageId and UserId are required.");
            }

            if (!Guid.TryParse(userId, out var userIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid UserId format: {UserId}", userId);
                return Result<bool>.Failure("Invalid UserId format.");
            }

            if (!Guid.TryParse(messageId, out var messageIdGuid))
            {
                _logger.LogWarning("[MessageService] Invalid MessageId format: {MessageId}", messageId);
                return Result<bool>.Failure("Invalid MessageId format.");
            }

            var isUserExists = await _unitOfWork.Users.ExistsAsync(u => u.Id == userIdGuid);
            if (!isUserExists)
            {
                _logger.LogWarning("[MessageService] MarkAsReadAsync failed — user not found: {UserId}", userId);
                return Result<bool>.Failure("User not found.");
            }

            var message = await _unitOfWork.MessageRepository.GetAsync(m => m.Id == messageIdGuid);
            if (message is null)
            {
                _logger.LogWarning("[MessageService] MarkAsReadAsync failed — message not found: {MessageId}", messageId);
                return Result<bool>.Failure("Message not found.");
            }

            // If already read, skip update
            if (message.IsRead)
            {
                _logger.LogInformation("[MessageService] Message {MessageId} already marked as read.", messageId);
                return Result<bool>.SuccessResult(true);
            }

            message.IsRead = true;

            await _unitOfWork.MessageRepository.UpdateAsync(message);
            var changes = await _unitOfWork.SaveChangesAsync();

            if (changes == 0)
            {
                _logger.LogError("[MessageService] MarkAsReadAsync failed — No changes saved for MessageId: {MessageId}", messageId);
                return Result<bool>.Failure("Failed to mark message as read.");
            }

            _logger.LogInformation("[MessageService] Message {MessageId} successfully marked as read by User {UserId}", messageId, userId);
            return Result<bool>.SuccessResult(true);
        }

    }
}
