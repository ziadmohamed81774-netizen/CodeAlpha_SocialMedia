
using Microsoft.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddCors(options =>
    options.AddDefaultPolicy(p =>
        p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()));

var app = builder.Build();
app.UseCors();
app.UseDefaultFiles();
app.UseStaticFiles();

string cs = "Server=localhost;Database=CodeAlpha_SocialMedia;Trusted_Connection=True;TrustServerCertificate=True;";

string Hash(string password) =>
    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));

app.MapPost("/api/register", async (UserRequest u) =>
{
    if (string.IsNullOrWhiteSpace(u.FullName) ||
        string.IsNullOrWhiteSpace(u.Email) ||
        string.IsNullOrWhiteSpace(u.Password))
        return Results.BadRequest("All fields are required.");

    try
    {
        using var con = new SqlConnection(cs);
        await con.OpenAsync();
        using var cmd = new SqlCommand(
            "INSERT INTO Users(FullName,Email,Password) VALUES(@n,@e,@p); SELECT SCOPE_IDENTITY();", con);
        cmd.Parameters.AddWithValue("@n", u.FullName);
        cmd.Parameters.AddWithValue("@e", u.Email);
        cmd.Parameters.AddWithValue("@p", Hash(u.Password));
        var id = await cmd.ExecuteScalarAsync();
        return Results.Ok(new { userID = Convert.ToInt32(id), name = u.FullName });
    }
    catch
    {
        return Results.BadRequest("Email already exists or database error.");
    }
});

app.MapPost("/api/login", async (LoginRequest u) =>
{
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(
        "SELECT UserID,FullName,Password FROM Users WHERE Email=@e", con);
    cmd.Parameters.AddWithValue("@e", u.Email);
    using var r = await cmd.ExecuteReaderAsync();
    if (!await r.ReadAsync() ||
        r.GetString(2) != Hash(u.Password))
        return Results.BadRequest("Invalid email or password.");

    return Results.Ok(new { userID = r.GetInt32(0), name = r.GetString(1) });
});

app.MapGet("/api/posts", async () =>
{
    var posts = new List<object>();
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(@"
        SELECT p.PostID,p.UserID,u.FullName,p.Content,p.CreatedAt,
        (SELECT COUNT(*) FROM Likes l WHERE l.PostID=p.PostID) Likes,
        (SELECT COUNT(*) FROM Comments c WHERE c.PostID=p.PostID) Comments
        FROM Posts p JOIN Users u ON p.UserID=u.UserID
        ORDER BY p.CreatedAt DESC", con);
    using var r = await cmd.ExecuteReaderAsync();
    while (await r.ReadAsync())
        posts.Add(new {
            postID = r.GetInt32(0), userID = r.GetInt32(1),
            name = r.GetString(2), content = r.GetString(3),
            createdAt = r.GetDateTime(4),
            likes = r.GetInt32(5), comments = r.GetInt32(6)
        });
    return Results.Ok(posts);
});

app.MapPost("/api/posts", async (PostRequest p) =>
{
    if (p.UserID <= 0 || string.IsNullOrWhiteSpace(p.Content))
        return Results.BadRequest("Invalid post.");
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(
        "INSERT INTO Posts(UserID,Content) VALUES(@u,@c)", con);
    cmd.Parameters.AddWithValue("@u", p.UserID);
    cmd.Parameters.AddWithValue("@c", p.Content);
    await cmd.ExecuteNonQueryAsync();
    return Results.Ok(new { message = "Post created!" });
});

app.MapPost("/api/likes", async (LikeRequest l) =>
{
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(@"
        IF EXISTS(SELECT 1 FROM Likes WHERE UserID=@u AND PostID=@p)
        DELETE FROM Likes WHERE UserID=@u AND PostID=@p
        ELSE
        INSERT INTO Likes(UserID,PostID) VALUES(@u,@p)", con);
    cmd.Parameters.AddWithValue("@u", l.UserID);
    cmd.Parameters.AddWithValue("@p", l.PostID);
    await cmd.ExecuteNonQueryAsync();
    return Results.Ok(new { message = "Like updated." });
});

app.MapPost("/api/comments", async (CommentRequest c) =>
{
    if (string.IsNullOrWhiteSpace(c.Content))
        return Results.BadRequest("Comment is required.");
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(
        "INSERT INTO Comments(UserID,PostID,Content) VALUES(@u,@p,@c)", con);
    cmd.Parameters.AddWithValue("@u", c.UserID);
    cmd.Parameters.AddWithValue("@p", c.PostID);
    cmd.Parameters.AddWithValue("@c", c.Content);
    await cmd.ExecuteNonQueryAsync();
    return Results.Ok(new { message = "Comment added." });
});

app.MapGet("/api/comments/{postID:int}", async (int postID) =>
{
    var comments = new List<object>();
    using var con = new SqlConnection(cs);
    await con.OpenAsync();
    using var cmd = new SqlCommand(@"
        SELECT u.FullName,c.Content,c.CreatedAt
        FROM Comments c JOIN Users u ON c.UserID=u.UserID
        WHERE c.PostID=@p ORDER BY c.CreatedAt", con);
    cmd.Parameters.AddWithValue("@p", postID);
    using var r = await cmd.ExecuteReaderAsync();
    while (await r.ReadAsync())
        comments.Add(new { name = r.GetString(0), content = r.GetString(1), date = r.GetDateTime(2) });
    return Results.Ok(comments);
});

app.Run("http://localhost:5055");

public record UserRequest(string FullName, string Email, string Password);
public record LoginRequest(string Email, string Password);
public record PostRequest(int UserID, string Content);
public record LikeRequest(int UserID, int PostID);
public record CommentRequest(int UserID, int PostID, string Content);
