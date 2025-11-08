using Application.Common.Model;
using Application.DTOs.Chat;
using Application.Interfaces;
using AutoMapper;
using AutoMapper.Execution;
using AutoMapper.QueryableExtensions;
using ChatApp.Domain.Entities;
using Domain.Factories;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Application.Services.Chat
{
    public class ChatRoomService : IChatRoomService
    {
        private readonly IUnitOfWork _unitOfwork;
        private readonly IMapper  _mapper;
        private readonly ILogger<ChatRoomService> _logger;
        public ChatRoomService(IUnitOfWork unitOfwork,IMapper mapper,ILogger<ChatRoomService> logger)
        {
            _unitOfwork = unitOfwork;
            _mapper = mapper;
            _logger = logger;
        }
        public async Task<Result<string>> AddUserToGroupChatAsync(AddUserToGroupChatDto dto)
        {
            _logger.LogInformation("[ChatRoomService] Attempting to add user {UserId} to chat room {ChatRoomId}", dto.userId, dto.chatRoomId);

            if (string.IsNullOrWhiteSpace(dto.chatRoomId) || string.IsNullOrWhiteSpace(dto.userId))
            {
                _logger.LogWarning("[ChatRoomService] AddUserToGroupChatAsync called with null or empty ChatRoomId or UserId. ChatRoomId: {ChatRoomId}, UserId: {UserId}", dto.chatRoomId, dto.userId);
                return Result<string>.Failure("ChatRoomId and UserId cannot be null or empty.");
            }

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .GetById(dto.chatRoomId, includeProperties: "UserChats");

                if (chatRoom == null)
                {
                    _logger.LogWarning("[ChatRoomService] Chat room not found. ChatRoomId: {ChatRoomId}", dto.chatRoomId);
                    return Result<string>.Failure("Chat room not found.");
                }

                var userExists = await _unitOfwork.Users.ExistsAsync(u => u.Id.ToString() == dto.userId);
                if (!userExists)
                {
                    _logger.LogWarning("[ChatRoomService] User not found. UserId: {UserId}", dto.userId);
                    return Result<string>.Failure("User not found.");
                }

                var isMember = chatRoom.UserChats?.Any(uc => uc.UserId.ToString() == dto.userId) ?? false;
                if (isMember)
                {
                    _logger.LogInformation("[ChatRoomService] User {UserId} is already a member of chat room {ChatRoomId}", dto.userId, dto.chatRoomId);
                    return Result<string>.Failure("User is already a member of this chat.");
                }

                var userChat = new UserChat
                {
                    ChatRoomId = chatRoom.Id,
                    UserId = Guid.Parse(dto.userId),
                    Role = ChatRole.Admin,
                    JoinedAt = DateTime.UtcNow
                };

                chatRoom.UserChats.Add(userChat);
                await _unitOfwork.SaveChangesAsync();

                _logger.LogInformation("[ChatRoomService] User {UserId} added to chat room {ChatRoomId} successfully", dto.userId, dto.chatRoomId);

                return Result<string>.SuccessResult("User successfully added to the group.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomService] Exception occurred while adding user {UserId} to chat room {ChatRoomId}", dto.userId, dto.chatRoomId);
                return Result<string>.Failure($"An error occurred: {ex.Message}");
            }
        }

        public async Task<Result<ChatRoomDto>> CreateGroupChatAsync(CreateGroupChatDto dto)
        {
            _logger.LogInformation("[ChatRoomService] Attempting to create a new group chat with name '{GroupName}' by creator {CreatorId}", dto?.Name, dto?.CreatorId);

            if (dto is null)
            {
                _logger.LogWarning("[ChatRoomService] CreateGroupChatAsync called with null DTO.");
                return Result<ChatRoomDto>.Failure("Invalid data.");
            }

            if (string.IsNullOrWhiteSpace(dto.Name))
            {
                _logger.LogWarning("[ChatRoomService] Group name is required.");
                return Result<ChatRoomDto>.Failure("Group name is required.");
            }

            if (string.IsNullOrWhiteSpace(dto.CreatorId))
            {
                _logger.LogWarning("[ChatRoomService] CreatorId is required.");
                return Result<ChatRoomDto>.Failure("CreatorId is required.");
            }

            if (!Guid.TryParse(dto.CreatorId, out var creatorId))
            {
                _logger.LogWarning("[ChatRoomService] Invalid CreatorId format: {CreatorId}", dto.CreatorId);
                return Result<ChatRoomDto>.Failure("Invalid CreatorId format.");
            }

            try
            {
                if (await _unitOfwork.ChatRoomRepository.ExistsAsync(c => c.Name == dto.Name && c.IsGroup))
                {
                    _logger.LogWarning("[ChatRoomService] A group chat with the same name '{GroupName}' already exists.", dto.Name);
                    return Result<ChatRoomDto>.Failure("A group chat with the same name already exists.");
                }

                var memberGuids = dto.MemberIds.Distinct().Select(Guid.Parse).ToList();
                if (!memberGuids.Contains(creatorId))
                    memberGuids.Add(creatorId);

                var users = await _unitOfwork.Users.GetAllAsync(u => memberGuids.Contains(u.Id));
                if (!users.Any(u => u.Id == creatorId))
                {
                    _logger.LogWarning("[ChatRoomService] Creator user not found. CreatorId: {CreatorId}", creatorId);
                    return Result<ChatRoomDto>.Failure("Creator user not found.");
                }

                var chatRoom = ChatRoomFactory.CreateGroupChat(creatorId,memberGuids,dto.Name,dto.Description);

                await _unitOfwork.ChatRoomRepository.AddAsync(chatRoom);
                await _unitOfwork.SaveChangesAsync();

                var chatRoomResult = await _unitOfwork.ChatRoomRepository
                    .Query()
                    .Where(x => x.Id == chatRoom.Id)
                    .Include(x => x.UserChats).ThenInclude(o => o.User)
                    .AsNoTracking()
                    .FirstOrDefaultAsync();

                var resultDto = _mapper.Map<ChatRoomDto>(chatRoomResult);

                _logger.LogInformation("[ChatRoomService] Group chat '{GroupName}' created successfully with ID {ChatRoomId}", dto.Name, chatRoom.Id);

                return Result<ChatRoomDto>.SuccessResult(resultDto);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomService] Exception occurred while creating group chat '{GroupName}'", dto.Name);
                return Result<ChatRoomDto>.Failure("An unexpected error occurred while creating the group chat.");
            }
        }

        public async Task<Result<ChatRoomDto>> CreatePrivateChatAsync(string user1Id, string user2Id)
        {
            _logger.LogInformation("[ChatRoomService] Attempting to create private chat between users {User1Id} and {User2Id}", user1Id, user2Id);

            if (string.IsNullOrWhiteSpace(user1Id) || string.IsNullOrWhiteSpace(user2Id))
            {
                _logger.LogWarning("[ChatRoomService] CreatePrivateChatAsync called with null or empty user IDs. User1Id: {User1Id}, User2Id: {User2Id}", user1Id, user2Id);
                return Result<ChatRoomDto>.Failure("User IDs cannot be null or empty.");
            }

            // Parse user IDs once
            if (!Guid.TryParse(user1Id, out var user1IdGuid))
            {
                _logger.LogWarning("[ChatRoomService] Invalid format for User1Id: {User1Id}", user1Id);
                return Result<ChatRoomDto>.Failure($"Invalid format for User1Id: {user1Id}");
            }

            if (!Guid.TryParse(user2Id, out var user2IdGuid))
            {
                _logger.LogWarning("[ChatRoomService] Invalid format for User2Id: {User2Id}", user2Id);
                return Result<ChatRoomDto>.Failure($"Invalid format for User2Id: {user2Id}");
            }

            try
            {
                // Check if users exist using Guid comparison (faster than string comparison)
                var user1Exists = await _unitOfwork.Users.ExistsAsync(u => u.Id == user1IdGuid);
                var user2Exists = await _unitOfwork.Users.ExistsAsync(u => u.Id == user2IdGuid);

                if (!user1Exists || !user2Exists)
                {
                    _logger.LogWarning("[ChatRoomService] One or both users not found. User1Id: {User1Id}, User2Id: {User2Id}", user1Id, user2Id);
                    return Result<ChatRoomDto>.Failure("One or both users not found.");
                }

                var existingChat = await _unitOfwork.ChatRoomRepository.GetPrivateChatBetweenUsersAsync(user1IdGuid, user2IdGuid);
                if (existingChat != null)
                {
                    _logger.LogInformation("[ChatRoomService] Private chat already exists between users {User1Id} and {User2Id}", user1Id, user2Id);
                    return Result<ChatRoomDto>.Failure("A private chat between these users already exists.");
                }

                var chatRoom = ChatRoomFactory.CreatePrivateChatRoomFactory(user1IdGuid, user2IdGuid);

                await _unitOfwork.ChatRoomRepository.AddAsync(chatRoom);
                await _unitOfwork.SaveChangesAsync();

                var chatRoomDto = _mapper.Map<ChatRoomDto>(chatRoom);

                _logger.LogInformation("[ChatRoomService] Private chat created successfully between users {User1Id} and {User2Id}. ChatRoomId: {ChatRoomId}", user1Id, user2Id, chatRoom.Id);

                return Result<ChatRoomDto>.SuccessResult(chatRoomDto);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatRoomService] Exception occurred while creating private chat between users {User1Id} and {User2Id}", user1Id, user2Id);
                return Result<ChatRoomDto>.Failure($"An error occurred while creating private chat: {ex.Message}");
            }
        }


        public async Task<Result<string>> DeleteChatRoomAsync(string chatRoomId)
        {
            _logger.LogInformation("[ChatService] DeleteChatRoomAsync called with ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[ChatService] DeleteChatRoomAsync failed — ChatRoomId is null or empty.");
                return Result<string>.Failure("ChatRoomId cannot be null or empty.");
            }

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository.GetById(chatRoomId);

                if (chatRoom == null)
                {
                    _logger.LogWarning("[ChatService] No chat room found with ID: {ChatRoomId}", chatRoomId);
                    return Result<string>.Failure($"No chat room found with ID: {chatRoomId}");
                }

                await _unitOfwork.ChatRoomRepository.DeleteAsync(chatRoom);
                var changes = await _unitOfwork.SaveChangesAsync();

                if (changes <= 0)
                {
                    _logger.LogWarning("[ChatService] Failed to delete chat room {ChatRoomId} — no changes were saved.", chatRoomId);
                    return Result<string>.Failure("Failed to delete the chat room. No changes were saved.");
                }

                _logger.LogInformation("[ChatService] Chat room {ChatRoomId} deleted successfully.", chatRoomId);
                return Result<string>.SuccessResult($"Chat room '{chatRoomId}' deleted successfully.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Unexpected error while deleting chat room {ChatRoomId}.", chatRoomId);
                return Result<string>.Failure($"An error occurred while deleting the chat room: {ex.Message}");
            }
        }


        public async Task<Result<string>> DemoteUserFromAdminAsync(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatService] DemoteUserFromAdminAsync called with ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] ChatRoomId or UserId is null or empty.");
                return Result<string>.Failure("ChatRoomId and UserId cannot be null or empty.");
            }

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .GetById(chatRoomId, includeProperties: "UserChats");

                if (chatRoom == null)
                {
                    _logger.LogWarning("[ChatService] Chat room with ID '{ChatRoomId}' not found.", chatRoomId);
                    return Result<string>.Failure($"Chat room with ID '{chatRoomId}' not found.");
                }
                if (!Guid.TryParse(userId, out var userIdGuid))
                {
                    _logger.LogWarning("[ChatService] Failed to parse UserId '{UserId}' from string to Guid.", userId);
                    return Result<string>.Failure($"Failed to parse UserId from string to Guid: {userId}");
                }

                var userChat = chatRoom.UserChats
                    .FirstOrDefault(x => x.UserId == userIdGuid &&
                    x.Role == ChatRole.Admin);

                if (userChat == null)
                {
                    _logger.LogWarning("[ChatService] User '{UserId}' is not an admin in chat room '{ChatRoomId}'.", userId, chatRoomId);
                    return Result<string>.Failure("User is not an admin in this chat room.");
                }

                // Demote to member
                userChat.Role = ChatRole.Member;
                await _unitOfwork.ChatRoomRepository.UpdateAsync(chatRoom);

                var changes = await _unitOfwork.SaveChangesAsync();
                if (changes <= 0)
                {
                    _logger.LogWarning("[ChatService] No changes were saved while demoting user '{UserId}' in chat room '{ChatRoomId}'.", userId, chatRoomId);
                    return Result<string>.Failure("No changes were saved. Demotion failed.");
                }

                _logger.LogInformation("[ChatService] User '{UserId}' successfully demoted to member in chat room '{ChatRoomId}'.", userId, chatRoomId);
                return Result<string>.SuccessResult($"User '{userId}' was demoted to member successfully.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Unexpected error while demoting user '{UserId}' from admin in chat room '{ChatRoomId}'.", userId, chatRoomId);
                return Result<string>.Failure($"An error occurred while demoting user from admin: {ex.Message}");
            }
        }


        public async Task<Result<IEnumerable<ChatRoomListDto>>> GetAllChatRoomsForUserAsync(string userId)
        {
            _logger.LogInformation("[ChatService] GetAllChatRoomsForUserAsync called with UserId: {UserId}", userId);

            if (string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] User ID is null or empty.");
                return Result<IEnumerable<ChatRoomListDto>>.Failure("User ID cannot be null or empty.");
            }

            try
            {
                if (!Guid.TryParse(userId, out var userIdGuid))
                {
                    _logger.LogWarning("[ChatService] Failed to parse UserId '{UserId}' from string to Guid.", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure($"Failed to parse UserId from string to Guid: {userId}");
                }
                var userExists = await _unitOfwork.Users.ExistsAsync(u => u.Id == userIdGuid);
                if (!userExists)
                {
                    _logger.LogWarning("[ChatService] User with ID '{UserId}' does not exist.", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure($"User with ID '{userId}' not found.");
                }

                var chatRooms = await _unitOfwork.ChatRoomRepository.GetAllChatRoomForUserAsync(userId);
                if (chatRooms == null || !chatRooms.Any())
                {
                    _logger.LogInformation("[ChatService] No chat rooms found for user '{UserId}'.", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure("No chat rooms found for this user.");
                }

                var chatRoomDtos = chatRooms.Select(_mapper.Map<ChatRoomListDto>).ToList();

                _logger.LogInformation("[ChatService] Retrieved {Count} chat rooms for user '{UserId}'.", chatRoomDtos.Count, userId);
                return Result<IEnumerable<ChatRoomListDto>>.SuccessResult(chatRoomDtos);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Unexpected error while retrieving chat rooms for user '{UserId}'.", userId);
                return Result<IEnumerable<ChatRoomListDto>>.Failure($"An error occurred while retrieving chat rooms: {ex.Message}");
            }
        }

        public async Task<Result<ChatRoomDto>> GetChatRoomByIdAsync(string chatRoomId)
        {
            _logger.LogInformation("[ChatService] GetChatRoomByIdAsync called with ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[ChatService] ChatRoomId is null or empty.");
                return Result<ChatRoomDto>.Failure("ChatRoomId cannot be null or empty.");
            }

            if (!Guid.TryParse(chatRoomId, out var roomGuid))
            {
                _logger.LogWarning("[ChatService] Invalid ChatRoomId format: {ChatRoomId}", chatRoomId);
                return Result<ChatRoomDto>.Failure("Invalid ChatRoomId format.");
            }

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .Query()
                    .AsNoTracking()
                    .Where(x => x.Id == roomGuid)
                    .ProjectTo<ChatRoomDto>(_mapper.ConfigurationProvider)
                    .FirstOrDefaultAsync();

                if (chatRoom is null)
                {
                    _logger.LogWarning("[ChatService] No chat room found with ID: {ChatRoomId}", chatRoomId);
                    return Result<ChatRoomDto>.Failure($"No chat room found with ID: {chatRoomId}");
                }

                _logger.LogInformation("[ChatService] Chat room retrieved successfully: {ChatRoomId}", chatRoomId);
                return Result<ChatRoomDto>.SuccessResult(chatRoom);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Unexpected error while retrieving chat room with ID: {ChatRoomId}", chatRoomId);
                return Result<ChatRoomDto>.Failure("An unexpected error occurred while retrieving the chat room.");
            }
        }

        public async Task<Result<IEnumerable<UserChatDto>>> GetGroupChatMembersAsync(string chatRoomId)
        {
            _logger.LogInformation("[ChatService] GetGroupChatMembersAsync called with ChatRoomId: {ChatRoomId}", chatRoomId);

            if (string.IsNullOrWhiteSpace(chatRoomId))
            {
                _logger.LogWarning("[ChatService] ChatRoomId is null or empty.");
                return Result<IEnumerable<UserChatDto>>.Failure("Chat room ID cannot be null or empty.");
            }

            try
            {
                if (!Guid.TryParse(chatRoomId, out var chatRoomIdGuid))
                {
                    _logger.LogWarning("[ChatService] Failed to parse ChatRoomId '{UserId}' from string to Guid.", chatRoomId);
                    return Result<IEnumerable<UserChatDto>>.Failure($"Failed to parse chatRoomId from string to Guid: {chatRoomId}");
                }

                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .Query()
                    .Include(cr => cr.UserChats)
                    .ThenInclude(uc => uc.User)
                    .FirstOrDefaultAsync(x => x.Id == chatRoomIdGuid);

                if (chatRoom == null)
                {
                    _logger.LogWarning("[ChatService] Chat room not found with ID: {ChatRoomId}", chatRoomId);
                    return Result<IEnumerable<UserChatDto>>.Failure("Chat room not found.");
                }

                var members = chatRoom.UserChats.ToList();

                if (members == null || !members.Any())
                {
                    _logger.LogInformation("[ChatService] Chat room {ChatRoomId} contains no members.", chatRoomId);
                    return Result<IEnumerable<UserChatDto>>.Failure("Chat room doesn't contain any members.");
                }

                var membersDto = members.Select(_mapper.Map<UserChatDto>).ToList();

                _logger.LogInformation("[ChatService] Retrieved {Count} members for chat room {ChatRoomId}", membersDto.Count, chatRoomId);
                return Result<IEnumerable<UserChatDto>>.SuccessResult(membersDto);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] An error occurred while retrieving members for chat room {ChatRoomId}", chatRoomId);
                return Result<IEnumerable<UserChatDto>>.Failure($"An error occurred: {ex.Message}");
            }
        }

        public async Task<Result<IEnumerable<ChatRoomListDto>>> GetRecentChatsAsync(string userId, int limit = 10)
        {
            _logger.LogInformation("[ChatService] GetRecentChatsAsync called for UserId: {UserId}, Limit: {Limit}", userId, limit);

            if (string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] UserId is null or empty.");
                return Result<IEnumerable<ChatRoomListDto>>.Failure("User ID cannot be null or empty.");
            }

            try
            {
                var userExists = await _unitOfwork.Users.ExistsAsync(userId);
                if (!userExists)
                {
                    _logger.LogWarning("[ChatService] User with ID {UserId} does not exist.", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure($"User with ID '{userId}' does not exist.");
                }
                if (!Guid.TryParse(userId, out var userIdGuid))
                {
                    _logger.LogWarning("[ChatService] Failed to parse UserId '{UserId}' from string to Guid.", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure($"Failed to parse UserId from string to Guid: {userId}");
                }
                var chatRooms = await _unitOfwork.ChatRoomRepository
                    .Query()
                    .Where(cr => cr.UserChats.Any(uc => uc.UserId.ToString() == userId))
                    .OrderByDescending(cr => cr.LastMessage) 
                    .Take(limit)
                    .ProjectTo<ChatRoomListDto>(_mapper.ConfigurationProvider)
                    .ToListAsync();

                if (chatRooms == null || !chatRooms.Any())
                {
                    _logger.LogInformation("[ChatService] No recent chats found for UserId: {UserId}", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure("No recent chats found.");
                }

                _logger.LogInformation("[ChatService] Retrieved {Count} recent chats for UserId: {UserId}", chatRooms.Count, userId);
                return Result<IEnumerable<ChatRoomListDto>>.SuccessResult(chatRooms);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] An error occurred while fetching recent chats for UserId: {UserId}", userId);
                return Result<IEnumerable<ChatRoomListDto>>.Failure($"An error occurred while fetching recent chats: {ex.Message}");
            }
        }

        public async Task<Result> PromoteUserToAdminAsync(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatService] PromoteUserToAdminAsync called for ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] ChatRoomId or UserId is null or empty. ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);
                return Result.Failure("ChatRoomId and UserId cannot be null or empty.");
            }

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .GetById(chatRoomId, includeProperties: "UserChats");

                if (chatRoom == null)
                {
                    _logger.LogWarning("[ChatService] Chat room not found. ChatRoomId: {ChatRoomId}", chatRoomId);
                    return Result.Failure($"Chat room with ID '{chatRoomId}' was not found.");
                }

                var userChat = chatRoom.UserChats.FirstOrDefault(uc => uc.UserId.ToString() == userId);
                if (userChat == null)
                {
                    _logger.LogWarning("[ChatService] User is not a member of this chat room. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                    return Result.Failure($"User with ID '{userId}' is not a member of this chat room.");
                }

                if (userChat.Role == ChatRole.Admin)
                {
                    _logger.LogInformation("[ChatService] User is already an admin. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                    return Result.Failure("User is already an admin in this chat room.");
                }

                userChat.Role = ChatRole.Admin;

                await _unitOfwork.ChatRoomRepository.UpdateAsync(chatRoom);
                var changes = await _unitOfwork.SaveChangesAsync();

                if (changes == 0)
                {
                    _logger.LogWarning("[ChatService] No changes were saved while promoting user. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                    return Result.Failure("No changes were saved to the database.");
                }

                _logger.LogInformation("[ChatService] User promoted to admin successfully. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                return Result.SuccessResult();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Error occurred while promoting user to admin. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                return Result.Failure($"An error occurred while promoting user to admin: {ex.Message}");
            }
        }


        public async Task<Result> RemoveUserFromGroupChatAsync(string chatRoomId, string userId)
        {
            _logger.LogInformation("[ChatService] RemoveUserFromGroupChatAsync called. ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);

            if (string.IsNullOrWhiteSpace(chatRoomId) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] ChatRoomId or UserId is null or empty. ChatRoomId: {ChatRoomId}, UserId: {UserId}", chatRoomId, userId);
                return Result.Failure("ChatRoomId and UserId cannot be null or empty.");
            }

            try
            {
                if (!Guid.TryParse(userId, out var userIdGuid))
                {
                    _logger.LogWarning("[ChatService] Failed to parse UserId '{UserId}' from string to Guid.", userId);
                    return Result.Failure($"Failed to parse UserId from string to Guid: {userId}");
                }
                var chatRoom = await _unitOfwork.ChatRoomRepository.GetById(chatRoomId, includeProperties: "UserChats");

                if (chatRoom is null)
                {
                    _logger.LogWarning("[ChatService] Chat room not found. ChatRoomId: {ChatRoomId}", chatRoomId);
                    return Result.Failure("Chat Room not found");
                }

                var userChat = chatRoom.UserChats.FirstOrDefault(x => x.UserId == userIdGuid);
                if (userChat is null)
                {
                    _logger.LogWarning("[ChatService] User not found in chat room. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId) ;
                    return Result.Failure("User is not found in the chat room");
                }

                chatRoom.UserChats.Remove(userChat);

                await _unitOfwork.ChatRoomRepository.UpdateAsync(chatRoom);
                var changes = await _unitOfwork.SaveChangesAsync();

                if (changes == 0)
                {
                    _logger.LogWarning("[ChatService] No changes were saved while removing user. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                    return Result.Failure("No changes were saved to the database.");
                }

                _logger.LogInformation("[ChatService] User removed successfully from chat room. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                return Result.SuccessResult();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Error occurred while removing user from chat room. UserId: {UserId}, ChatRoomId: {ChatRoomId}", userId, chatRoomId);
                return Result.Failure($"An error occurred while removing user from group chat: {ex.Message}");
            }
        }

        public async Task<Result<IEnumerable<ChatRoomListDto>>> SearchChatRoomsAsync(string keyword, string userId)
        {
            _logger.LogInformation("[ChatService] SearchChatRoomsAsync called. Keyword: {Keyword}, UserId: {UserId}", keyword, userId);

            if (string.IsNullOrWhiteSpace(keyword) || string.IsNullOrWhiteSpace(userId))
            {
                _logger.LogWarning("[ChatService] Keyword or UserId is null or empty. Keyword: {Keyword}, UserId: {UserId}", keyword, userId);
                return Result<IEnumerable<ChatRoomListDto>>.Failure("Keyword and UserId cannot be null or empty.");
            }

            try
            {
                if (!Guid.TryParse(userId, out var parsedUserId))
                {
                    _logger.LogWarning("[ChatService] Failed to parse UserId to Guid. UserId: {UserId}", userId);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure($"Invalid UserId format: {userId}");
                }

                _logger.LogInformation("[ChatService] Querying chat rooms for UserId: {UserId} with Keyword: {Keyword}", userId, keyword);

                var chatRooms = await _unitOfwork.ChatRoomRepository
                    .Query()
                    .Include(x => x.UserChats)
                        .ThenInclude(uc => uc.User)
                    .Include(x => x.Messages)
                        .ThenInclude(m => m.Sender)
                    .Where(x => x.UserChats.Any(y => y.UserId == parsedUserId)
                        && (string.IsNullOrEmpty(keyword) || EF.Functions.Like(x.Name, $"%{keyword}%")))
                    .ToListAsync();

                if (chatRooms == null || !chatRooms.Any())
                {
                    _logger.LogInformation("[ChatService] No chat rooms found for UserId: {UserId} with Keyword: {Keyword}", userId, keyword);
                    return Result<IEnumerable<ChatRoomListDto>>.Failure("No chat rooms found.");
                }

                var chatRoomDtos = chatRooms.Select(x =>
                {
                    var lastMessage = x.LastMessage;
                       

                    var otherUser = !x.IsGroup
                        ? x.UserChats.FirstOrDefault(uc => uc.UserId != parsedUserId)?.User
                        : null;

                    return new ChatRoomListDto
                    {
                        ChatRoomId = x.Id.ToString(),
                        Name = x.Name,
                        Description = x.Description,
                        IsGroup = x.IsGroup,
                        ProfileImageUrl = x.ProfileImageUrl,
                        LastActivityAt = lastMessage?.SentAt,
                        LastMessageContent = lastMessage?.Content,
                        LastMessageSenderName = lastMessage?.Sender.DisplayName,
                        LastMessageSentAt = lastMessage?.SentAt,
                        UnreadCount = x.Messages.Count(m => !m.MessageStatuses!
                            .Any(s => s.UserId == parsedUserId && s.IsRead)),
                        OtherUserId = otherUser?.Id.ToString(),
                        OtherUserName = otherUser?.DisplayName,
                        OtherUserImageUrl = otherUser?.ProfileImageUrl,
                        IsOnline = otherUser?.Status == Domain.Enums.UserStatus.Online
                    };
                }).ToList();

                _logger.LogInformation("[ChatService] Found {Count} chat rooms for UserId: {UserId} with Keyword: {Keyword}", chatRoomDtos.Count, userId, keyword);

                return Result<IEnumerable<ChatRoomListDto>>.SuccessResult(chatRoomDtos);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ChatService] Error occurred while searching chat rooms. UserId: {UserId}, Keyword: {Keyword}", userId, keyword);
                return Result<IEnumerable<ChatRoomListDto>>.Failure($"An error occurred while searching chat rooms: {ex.Message}");
            }
        }

        public async Task<Result> SetLastMessageAsync(string chatRoomId, string messageId)
        {
            if(string.IsNullOrEmpty(chatRoomId)||string.IsNullOrEmpty(messageId))
                return Result.Failure("ChatRoomId and UserId cannot be null or empty.");

            try
            {
                var ChatRoom = await _unitOfwork.ChatRoomRepository.GetById(chatRoomId);

                if (ChatRoom == null)
                    return Result.Failure("Chat Room is not found");

                var message = await _unitOfwork.MessageRepository
                    .GetAsync(x => x.Id.ToString() == messageId);

                if (message == null)
                    return Result.Failure("MessageService is null or empty");

                ChatRoom.LastMessage = message;
                ChatRoom.UpdatedAt = DateTime.Now;

                await _unitOfwork.ChatRoomRepository.UpdateAsync(ChatRoom);

               int changes = await _unitOfwork.SaveChangesAsync();

               if(changes == 0)
                   return Result.Failure("No changes were saved to the database.");

                return Result.SuccessResult();
            }
            catch (Exception ex)
            {
                return Result.Failure($"ann error occured while set last message Ex:{ex.Message}");
            }

        }

        public async Task<Result> UpdateChatRoomAsync(UpdateChatRoomDto dto)
        {
            if (dto is null)
                return Result.Failure("Chat room data is required.");

            try
            {
                var chatRoom = await _unitOfwork.ChatRoomRepository
                    .GetAsync(x => x.Id.ToString() == dto.chatRoomId);

                if (chatRoom is null)
                    return Result.Failure("Chat room not found.");

                _mapper.Map(dto, chatRoom);

                chatRoom.UpdatedAt = DateTime.UtcNow; 

                await _unitOfwork.ChatRoomRepository.UpdateAsync(chatRoom);
                await _unitOfwork.SaveChangesAsync();

                return Result.SuccessResult();
            }
            catch (Exception ex)
            {
                return Result.Failure($"An error occurred while updating chat room: {ex.Message}");
            }
        }
    }
}
