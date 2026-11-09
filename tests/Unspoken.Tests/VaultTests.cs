using System.Text;
using Unspoken.Core;

namespace Unspoken.Tests;

public class VaultTests
{
    [Fact]
    public void Secrets_survive_reopen_with_the_master_password()
    {
        using var home = new TestHome();
        home.CreateVault(("api-key", "sk-live-1234567890"));

        var dek = SecretVault.UnwrapKey(home.Paths, TestHome.Password);
        using var vault = SecretVault.Open(home.Paths, dek, writable: false);

        Assert.Equal("sk-live-1234567890", vault.GetValueForInjection("api-key"));
        Assert.Equal("sk-live-1234567890", vault.GetValueForInjection("API-KEY")); // names are case-insensitive
    }

    [Fact]
    public void Wrong_password_is_rejected()
    {
        using var home = new TestHome();
        home.CreateVault();

        var ex = Assert.Throws<UnspokenException>(() => SecretVault.UnwrapKey(home.Paths, "not the password!!"));
        Assert.Contains("Wrong master password", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Vault_file_contains_neither_values_nor_names_in_plaintext()
    {
        using var home = new TestHome();
        home.CreateVault(("SUPER_SECRET_NAME", "hunter2-value-xyz"));

        var bytes = File.ReadAllText(home.Paths.VaultFile, Encoding.UTF8);
        Assert.DoesNotContain("hunter2-value-xyz", bytes, StringComparison.Ordinal);
        Assert.DoesNotContain("SUPER_SECRET_NAME", bytes, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes("hunter2-value-xyz")), bytes, StringComparison.Ordinal);
    }

    [Fact]
    public void Tampered_vault_is_detected()
    {
        using var home = new TestHome();
        var dek = home.CreateVault(("a", "value-1234"));

        var json = File.ReadAllText(home.Paths.VaultFile);
        var marker = "\"ciphertext\":\"";
        var idx = json.LastIndexOf(marker, StringComparison.Ordinal) + marker.Length;
        var flipped = json[idx] == 'A' ? 'B' : 'A';
        File.WriteAllText(home.Paths.VaultFile, json[..idx] + flipped + json[(idx + 1)..]);

        var ex = Assert.Throws<UnspokenException>(() => SecretVault.Open(home.Paths, dek, writable: false));
        Assert.Equal(ExitCode.Locked, ex.Code);
    }

    [Fact]
    public void Change_password_keeps_secrets_and_retires_old_password()
    {
        using var home = new TestHome();
        home.CreateVault(("db", "pg-password-1"));

        SecretVault.ChangePassword(home.Paths, TestHome.Password, "a brand new long password");

        Assert.Throws<UnspokenException>(() => SecretVault.UnwrapKey(home.Paths, TestHome.Password));
        var dek = SecretVault.UnwrapKey(home.Paths, "a brand new long password");
        using var vault = SecretVault.Open(home.Paths, dek, writable: false);
        Assert.Equal("pg-password-1", vault.GetValueForInjection("db"));
    }

    [Fact]
    public void Remove_and_list_never_expose_values()
    {
        using var home = new TestHome();
        var dek = home.CreateVault(("one", "value-0001"), ("two", "value-0002"));
        using (var vault = SecretVault.Open(home.Paths, dek, writable: true))
        {
            Assert.True(vault.Remove("one"));
            vault.Save();
        }

        using var reopened = SecretVault.Open(home.Paths, dek, writable: false);
        var list = reopened.List();
        Assert.Equal(["two"], list.Select(i => i.Name));
        Assert.DoesNotContain(typeof(SecretInfo).GetProperties(), p => p.Name.Contains("Value", StringComparison.Ordinal));
    }

    [Fact]
    public void Creating_a_second_vault_in_the_same_place_fails()
    {
        using var home = new TestHome();
        home.CreateVault();
        Assert.Throws<UnspokenException>(() => SecretVault.Create(home.Paths, TestHome.Password, TestHome.FastIterations));
    }

    [Theory]
    [InlineData("../evil")]
    [InlineData("a b")]
    [InlineData("")]
    [InlineData("-leading-dash")]
    public void Invalid_names_are_rejected(string name)
    {
        var ex = Assert.Throws<UnspokenException>(() => SecretName.Validate(name));
        Assert.Equal(ExitCode.Usage, ex.Code);
    }

    [Fact]
    public void Too_short_values_are_rejected()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        using var vault = SecretVault.Open(home.Paths, dek, writable: true);
        Assert.Throws<UnspokenException>(() => vault.Set("pin", "123"));
    }

    [Fact]
    public void Read_only_vault_cannot_be_saved()
    {
        using var home = new TestHome();
        var dek = home.CreateVault();
        using var vault = SecretVault.Open(home.Paths, dek, writable: false);
        Assert.Throws<InvalidOperationException>(vault.Save);
    }
}
